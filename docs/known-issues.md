# Known issues

Back to the [README](../README.md).

- **MSSQL without TLS.** The MSSQL trap does not offer encryption, so clients that require
  it (the ODBC 18 default) are logged and refused.
- **The fake file system is per session.** The model makes up the host's files as a session
  goes on, so a file listed in one session may be missing in the next one from the same
  source.
- **Approximate token counts.** SSH history trimming and budgets count tokens locally (four
  ASCII characters per token, non-ASCII text weighted higher), so `[llm]
  trimmer_max_tokens` is an estimate rather than the provider's exact count.
- **Image size.** The Docker image is about 650 MB on disk, mostly the Python base image
  and the model provider client libraries. See
  [operations.md](operations.md#image-size-and-token-counting).
- **Invented commands are handled.** A chat model playing a shell can carry on past the
  prompt, type a command the client never sent and answer it. This is a known behaviour and
  Winnie handles it: every model reply is cut back to the output of the one input and one
  prompt before it is sent, stored or cached, and each cut is logged as a `Reply cut`
  event, so you can see how often it happens. A reply to an input that can print a
  prompt-shaped line itself (it contains `@`, `$`, a backtick, a backslash or `%`) is left
  whole rather than risk cutting real output.
- The daily budget is shared between processes on one host through a file lock; several
  hosts do not share one cap.
- Changing the SSH banner or the active scenario needs a restart.
