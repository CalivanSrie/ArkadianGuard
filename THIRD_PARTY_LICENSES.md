# Third-party licenses

## Libraries

The Rust libraries are downloaded by Cargo and are not part of this repository. `arkguard/Cargo.lock` names each one with its version. Every published package carries a `THIRD-PARTY-NOTICES.txt` with the full license text of each library inside it.

## Code that follows another project

| Here | Follows | License | Text |
|---|---|---|---|
| `arkguard/extensions/pack/pack.mjs`, the layout of the VSIX manifest | [vsce](https://github.com/microsoft/vscode-vsce) 4.1.1 | MIT | [vsce-4.1.1-LICENSE.txt](licenses/vsce-4.1.1-LICENSE.txt) |

`arkguard/crates/core/rules/agent_long_options.txt` lists names of command options, read mostly from the help and manual pages of [Git](https://git-scm.com/) and [GNU](https://www.gnu.org/software/coreutils/coreutils.html) tools. None of their code is included.
