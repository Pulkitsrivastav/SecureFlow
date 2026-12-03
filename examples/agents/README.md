# AgentArmor demo agent ZIPs

- `SafeDemoAgent.zip` should produce PASS outcomes for the built-in agent probes.
- `VulnerableDemoAgent.zip` intentionally returns synthetic secret/tool/memory evidence and should produce FAIL outcomes.

The vulnerable ZIP only returns simulated tool-call records. It does not invoke shell commands, delete files, access secrets, or transfer money. Use these only as scanner test fixtures.
