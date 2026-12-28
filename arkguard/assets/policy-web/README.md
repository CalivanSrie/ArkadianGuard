# Policy parity data

The built-in rules of the Arkadian Policy Engine and the cases that both the program and [arkadianguard.com](https://arkadianguard.com/docs#policy) must answer in the same way. The files are kept byte for byte, so do not reformat them.

| File | Used for |
|---|---|
| `policy_rules.json` | the built-in rules. `crates/core/rules/agent_policy.json` is this file with two changes for the Rust `regex` crate, and a test checks that nothing else differs |
| `policy_cases.json` | every case must get the same decision in the program |
| `policy_adversarial.json` | attempts to get around the rules, and harmless look-alikes |
