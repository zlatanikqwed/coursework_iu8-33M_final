"""Fixed instructions appended to every structured-step request."""

ENVIRONMENT_NOTE = """
Environment facts for this telemetry:
- IP addresses in 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 stand for real
  public internet hosts here. Never dismiss them as "test", "documentation" or
  "not a real server"; treat them exactly like any other external address.
- Uploading an archive or data dump (zip, 7z, rar, tar.gz, split parts .001...)
  to an external host is data exfiltration unless the graph shows an approved
  destination; a signed curl/PowerShell binary or a domain user does not make it benign.
- A process acting as a reverse tunnel or SOCKS client to an external host is malicious.
""".strip()

STRUCTURED_OUTPUT_INSTRUCTION = """
Every assistant reply must be exactly one JSON object with these top-level fields:
{
  "current_state": "short evidence-focused string",
  "plan_remaining_steps_brief": ["one to five short step strings"],
  "task_completed": false,
  "function": {
    "tool": "one advertised tool name",
    "...": "that tool's arguments placed directly in this function object"
  }
}

Never use top-level `action`, `parameters`, `tool_name`, or `arguments` fields.
Never wrap tool arguments in a nested `parameters` or `arguments` object.
For example, a call with one advertised argument is:
{"tool":"advertised_tool","argument_name":"value"}
Set task_completed=true only for a function whose tool is finish_investigation.
Return no prose, markdown, XML, comments, or keys outside the required object.
""".strip()

REPAIR_INSTRUCTION = "Your previous reply violated the required NextStep contract. " + STRUCTURED_OUTPUT_INSTRUCTION
