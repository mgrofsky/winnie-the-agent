# AI lineage diagram

![Winnie the Agent: AI lineage](winnie-ai-lineage.png)

`winnie-ai-lineage.png` and `winnie-ai-lineage.svg` are the dark-theme export, the primary
one. `winnie-ai-lineage-light.png` and `winnie-ai-lineage-light.svg` are the light-theme
export of the same scene. The drawing style matches the [data-flow diagram](README.md): the
code font (Comic Shanns) for all text and sloppiness 2 on every element. Both PNGs are 3,200
pixels wide, both SVGs embed their font, and no export embeds the scene.

The diagram covers every place the product sends data to a language model. It shows where
the data comes from, what is done to it first, which model gets it, how the answer is
checked, and where the answer ends up. It also shows what is recorded about each call.
[Security model](../security-model.md#what-the-model-can-and-cannot-influence) lists what
each model can and cannot influence.

## Columns

The diagram reads left to right, one row per kind of model call. The front-ends zone holds the
SSH and Telnet shell, the session summary and the protocol traps. The agents zone holds triage,
tune, detect and the actor assessment.

1. **Origins.** Visitors, in the Internet band at the bottom, send shell lines with a login
   name and protocol requests. SSH accepts any login name that is not in the account list,
   with any password, so the login name is visitor text too. The shell keeps each session's
   history of lines and replies. The agents read the event log, the triage records
   (usernames and SIP extensions tried at least three times) and the indicators in those
   records. The actor assessment reads evidence rows built in code from a source's triage
   records and, when the OTX lookup is on, from the stored OTX pulse answers: pulse names,
   authors and adversaries are third-party text. The rows carry the labels of the indicators
   and behaviour rules a record matched, the operator's own from the console's Settings
   screen among them, and the network class of the source. The feature switches on the same
   screen decide whether the indicator, behaviour rule and network class labels are in the
   rows, whether Suricata rule titles or rule ids are (`[suricata] show_titles`), and
   whether the actor stage runs at all (`[actor] enabled`; it calls the model only while
   `[actor] model` is on in `config.ini`). Bundled data: the persona prompt (`[llm] system_prompt` and the prompt file), the
   scenario's host profile, the fixed prompts and output schemas in the code, and the
   settings that pick each provider and model.
2. **Changes made before the model.** Each change sits on the row of the data it screens:
   - Shell lines are cut to 2,048 bytes. A local shell answer, a cached reply or a learned
     reply is used first, and then no call is made. Each session gets at most 50 model
     commands, under session, per-source and daily token caps.
   - The session summary runs under the same caps, and only when the session had a
     model-backed command.
   - The traps call no model unless `[listeners] llm` is on (it is off by default).
     Secret-shaped MCP calls never reach the model. The input is capped in length, the
     payload is wrapped as untrusted data, and at most four calls run at once, under the same token
     caps.
   - Triage cuts a transcript to 12,000 characters and each honeypot reply in it to 300. It
     wraps the transcript as untrusted data. A stored analysis with the same key answers
     instead of the model.
   - Tune sends only candidate changes. Usernames must match a fixed pattern, and passwords
     are never sent. The list is wrapped as untrusted data and sent only with at least two
     candidates.
   - Detect sends one line: an indicator type and two counts. It makes at most 10 calls a
     run.
   - The actor assessment calls no model unless `[actor] model` is on (it is off by default).
     OTX text in a row is cleaned, clipped and quoted, rule labels are cleaned and clipped,
     operator behaviour rules take only the room the other rows leave, InternetDB rows are
     never sent, and the rows are wrapped as untrusted data. It makes at most
     `[actor] max_calls_per_run` calls a run (5 by default), and a stored answer for the same
     rows means no call.
3. **The model.** There are two clients with separate settings:
   - The persona client (LangChain) serves the SSH and Telnet shell and the session summary.
     It uses one provider from `[llm] llm_provider`: OpenAI, Azure, Ollama, Amazon Bedrock,
     Gemini or Anthropic. It binds no tools and trims the history to `trimmer_max_tokens`
     (64,000 by default).
   - The JSON client (`agents/llm.py`) serves the traps, inside the front-ends process, and
     triage, the actor assessment, tune and detect, inside the agents container. Its provider is
     `[agents] provider`, Anthropic or Amazon Bedrock. It offers no tools and asks for one
     JSON object that must validate against a schema. A refusal counts as a failed answer.
     The agents' calls share a cap of 20 a run and 500 a UTC day.

   Keys travel only on red arrows: from the environment into a client, then to the provider
   with each request. Bedrock credentials come from the AWS credential chain. The code checks
   that a key is set but does not pass the key itself.
4. **Outputs and their checks.**
   - A persona reply is cut to one round of shell output, and code fences are removed. A
     reply that matches a fixed list of character-break patterns is replaced, and a reply can
     be retried once.
   - The session summary is free text; its judgement is found by substring, otherwise
     `UNKNOWN`.
   - Each trap re-validates the answer against its own schema. The model-server and MCP traps
     refuse an answer that holds a secret shape, markup, a vendor name, or a repeat of their
     own instructions. Decoy web pages refuse scripts, forms and off-site links. Any failure
     gets a canned reply or a protocol error.
   - Triage uses enums for intent, stage, skill and judgement, and patterns for technique ids.
     It keeps a model IOC only if the IOC appears verbatim in the transcript. Signals found by
     code set a floor under the judgement.
   - Tune takes only an order of indices. Unknown or repeated indices are dropped, and each
     change passes the tuner's fixed fences.
   - Detect takes a title of at most 100 characters and a description of at most 400, limited
     to a fixed character set. The rule body comes from a code template.
   - The actor assessment takes a label, a confidence and row numbers. Code checks every
     number and the citation rules; an answer that fails keeps the rules answer.
5. **Human decision and resting place.**
   - Persona and trap replies go back to the visitor's own session or connection after the
     code checks.
   - Triage records go to `reports/`, and the digest and console show their text escaped.
     Playbooks read only enum and numeric fields of a record. On a match, their local steps
     (per-source state) and notify steps (enabled connectors, within caps) run with no
     approval. Notifications carry fields computed by code; the model's narrative is added only
     when `[respond] include_narrative` is on, labeled untrusted. Enforce actions, publishing a
     detection among them, are queued only when `[respond] queue_enforce` is on, and then wait
     for the operator.
   - The tuner writes its changes to `decoy/overlay.json` directly, with a snapshot to roll
     back to. The front-ends read the overlay.
   - Detect writes Sigma drafts and `provenance.json` to `detections/pending/`. A draft moves
     to `detections/approved/` only when the operator approves a queued `publish_detection`
     action.
   - Actor assessments go to `reports/actors/`, which the console shows. Nothing acts on
     them.
   - When `[connector.s3_events]` is on (it is off by default), the export stage copies every
     complete event log line to an S3 bucket, persona replies and session summaries included.
6. **The record.** The event log, the export of it, and the analyst call counter; see
   [Records of model calls](#records-of-model-calls).

## Summary

- Persona and trap replies reach the visitor after code checks only, with no person in
  between. The models have no tools: their text is sent, logged or stored, and never run.
- The tuner's ranking decides which candidate changes are written to the overlay. The fences
  and the rollback apply, and there is no approval step.
- Only detection drafts and enforce actions wait for the operator. Playbook local and notify
  steps run on a match, chosen by code from enum fields that the triage model fills in.
- The model's text is reused in four places. Triage reads each logged persona reply, cut to
  300 characters. The reply cache and learned replies serve earlier persona replies to other
  sessions. The HTTP trap's page cache serves an earlier answer to later requests for the same
  page. Stored analyses reuse earlier triage answers.
- Detect's prompt holds no visitor text, and tune's holds no passwords.

## Colors and lines

| Mark | Meaning |
|---|---|
| Blue box (`#1d4ed8` on `#dbeafe`) | Application code: the model clients, the session summary parser, the export stage |
| Green box (`#15803d` on `#dcfce7`) | Safeguard: a check or change on its row, and the operator's decisions |
| Amber box (`#b45309` on `#fef3c7`) | Untrusted input or third party: visitors, what they send, the event log as read, the actor assessment's evidence rows (OTX pulse text) |
| Purple box (`#6d28d9` on `#ede9fe`) | A model provider |
| Gray box (`#4b5563` on `#f3f4f6`) | Bundled or stored data: prompts, settings, records, the overlay, drafts, the event log |
| Red box (`#dc2626` on `#fee2e2`) | A credential |
| Gray arrow (`#475569`) | Data, labeled with what moves |
| Red arrow | A flow that carries a credential |
| Double-headed red arrow | A request with a credential, and its answer |
| Dashed gray arrow | A read of bundled data |
| Dashed rectangle with a tab | A trust zone |
| Small dark tab with a number | The start of a numbered flow |

In the dark export, Excalidraw's dark theme shifts every color, so the same roles show as
lighter strokes on dark fills.

## Trust zones

- **Internet.** Visitors control everything they send: shell lines, login names and protocol
  requests (flow 1). The two model providers are the only services that get prompts. Each
  request carries a key, and the answer comes back on the same red arrow (flows 2, 4 and 7).
- **Front-ends.** The SSH server and the listeners process. They hold the persona client, the
  traps' JSON client, and the keys in their own environment.
- **Visitors (replies).** Two zones, one around the visitor's shell session and one around
  the visitor's protocol connection, where persona and trap replies end up (flow 5). Only
  the reply arrows enter them.
- **Agents container.** Triage, tune, detect and the actor assessment, their JSON client and
  the analyst key. The
  agents never send anything to a visitor.
- **The record.** The event log, the analyst call counter and the export stage that copies
  the log out when it is on.

## Numbered flows

1. **Visitor input.** Shell lines with the login name go to the SSH and Telnet shell.
   Protocol requests go to the traps (`SSH/ssh_server.py`, `listeners/`).
2. **Persona calls.** The persona client sends the prompt to the `[llm]` provider with that
   provider's key. The prompt holds the fixed persona prompt, the host profile, the session
   history and the new line, with the login name in the template (`agents/hooks.py`).
3. **Session summary.** At session end, a fixed instruction and the whole history go to the
   same provider (`SSH/ssh_server.py`).
4. **Trap calls.** Each trap's request goes through the budgeted call in
   `listeners/base.py` to the analyst provider. Each payload is wrapped as untrusted data
   with a random marker per call. Up to `[listeners] llm_attempts` (2 by default) requests
   are made, a second one only after a schema failure.
5. **Replies.** Checked persona and trap replies go back to the visitor.
6. **The event log.** It keeps every shell input and reply, with the step that answered it.
   It also keeps each trap request with its rung, and the SSH session summary with its
   judgement.
7. **Analyst calls.** Triage, tune, detect and the actor assessment send their wrapped prompts
   to the analyst provider and get JSON back (`agents/triage.py`, `agents/tuner.py`,
   `agents/detect.py`, `agents/actor.py`).
   Triage reads its input from the event log.
8. **Tune and detect input.** Tune sends candidates built from triage records; detect sends
   an indicator type and two counts.
9. **Outputs.** Triage writes records, tune writes overlay changes, and detect writes drafts.
10. **The operator.** The operator approves or rejects detection drafts and queued enforce
    actions (`agents/respond.py`).
11. **The call count.** Each analyst call is counted per UTC day in `analyst_calls.json`,
    before the request is sent.
12. **Export.** With `[connector.s3_events]` on, `python -m agents ship` copies every
    complete log line to an S3 bucket, passwords hashed by default (`agents/ship.py`).
13. **Actor assessment.** With `[actor] model` on (it is off by default), the actor stage
    sends one source's numbered evidence rows, built in code from its triage records and
    wrapped as untrusted data, to the analyst provider (`agents/actor.py`). The answer is a
    label, a confidence and row numbers. Code checks every number and the citation rules,
    in which baseline rows never count; an answer that fails keeps the rules answer. It is
    written to `reports/actors/` and shown in the console; nothing acts on it. OTX pulse text
    (pulse names, authors and adversaries) reaches the analyst model only inside the
    untrusted block, and only when the OTX lookup (`[connector.otx] enabled`, with `lookup`
    `read` or `true`) and `[actor] model` are both on. See [Actor assessment](../actor-assessment.md).

## Records of model calls

- **SSH.** The event log lines `User input` and `LLM response` keep the line and the reply
  in base64, with `reply_step`: model, cached, learned, local, fallback, capped, budget,
  offline or opener. The log also has events for `Budget exceeded`, `Model error` (error type
  and a clipped detail), `Model cap reached`, `Learned reply`, `Persona retry`, `Persona
  break` and `Reply cut`.
- **Telnet.** Each `Telnet input` event keeps the line, the reply (capped, as printable
  text) and the step that answered it, with `Reply cut`, `Learned reply` and `Persona retry`
  notices.
- **Token totals.** Daily token totals for the shell and the traps are kept in the budget
  state file.
- **Session summary.** The `Session summary` line keeps the text and the judgement. Triage
  copies the judgement into the session record as `upstream_judgement`.
- **Traps.** Each event keeps the request (capped), `rung` and the `llm` flag. The answer text
  is not kept. A call refused by the budget or failed shows only as the `fallback` rung.
- **Triage.** Each record keeps `llm_used`, `analysis_reused` and `analysis_key`.
- **Actor assessment.** Each source's file in `reports/actors/` keeps `basis` (`model` for a
  checked model answer), `asked` and `key`, the hash of the prompt and rows sent. The stage's
  result counts calls, reused answers, refused answers (`model_rejected`) and calls that gave
  no answer (`model_errors`).
- **Tune.** A record in `reports/tuner/` keeps the changes, the rejections and the snapshot.
- **Detect.** Each draft is marked `author: winnie detect agent (draft, needs human review)`,
  and `provenance.json` sits beside the drafts.
- **All analyst calls.** `analyst_calls.json` keeps the count for the UTC day, which the
  console shows read-only.
- **Not recorded anywhere.** The provider, the model name, the prompt and the token count of
  each call.

## Parts with no model

Respond and the playbooks, rule matching (Sigma, YARA, STIX, Suricata), threat feeds, the
operator console, the digest, the outbound connectors and the event export have no model
client. The export does carry model text out, as flow 12 shows.

With no model configured, every stage still works. The shell answers from its deterministic
shell. The traps send canned replies and protocol errors. Triage writes deterministic records,
tune keeps its own order, and detect uses fixed titles.

## Not drawn

- The reply cache and `learned_replies.json`, which serve an earlier persona reply without a
  model call: one to a session with an identical history, the other once three sessions from
  two networks agree.
- The HTTP trap's page cache, which keeps each unknown page's answer, a failure included, for
  later requests.
- The planted token: for a source marked for one, the host profile holds a fake credential
  that the sensor generated.
- The persona's retry and the trap's second request, which go to the same provider as the
  first.
