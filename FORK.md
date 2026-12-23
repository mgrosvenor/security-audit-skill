# What this fork changes

Base: [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) at `ff8913c`. The license is the same (MIT, `LICENSE`).

## Added here

- `TUNNELS-TLS-AND-LINUX-HOSTS.md`: WireGuard and other tunnels, packet filters, TLS identity, listeners, and privileged services.
- `RUST-PYTHON-AND-SHELL.md`: failure handling, process start, parsing, and language defaults.
- `FRAMEWORK-DEFAULTS.md`: sections for WireGuard, nftables and iptables, OpenSSH server, systemd service, Terraform, and GitHub Actions.
- `unit-review/plan-units.cjs`: the planner reviews nftables rules, `.tfvars`, networkd files, `sshd_config`, `rules.v4`, and cron files. Before, it skipped them as "not code".
- `check-redaction.cjs`: WireGuard, Cloudflare, Vault, and Terraform Cloud formats.
- `deps/scan-deps.cjs`: a Go `replace` line with a `+incompatible` version matches its `require` line. The two merged Go fixes disagreed, and the name of a locally replaced module could reach OSV.

## Merged from other forks

The commits keep their authors.

| Fork branch | Change |
|-------------|--------|
| `0xr3kt/scan-deps-source-fetch-errors` | A dependency source that was not fetched makes the run incomplete |
| `0xr3kt/final-report-unanswered` | The final report lists unanswered items as gaps |
| `0xr3kt/entry-groups-invalid-replies` | An invalid inventory reply stops the entry-point step |
| `gorkemhayan/yarn-alias-name`, `gorkemhayan/pyproject-direct-names`, `gorkemhayan/go-mod-replace` | Correct package names from yarn aliases, Python requirements, and Go `replace` lines |
| `manaspros/fix/go-incompatible-versions` | Go `+incompatible` versions |
| `ktwu1997/fix/issue-263` | Each agent has its own prompt file |
| `iamrudhresh/fix/94-repo-name-path`, `78-run-metadata-validation`, `79-dead-end-units`, `80-completion-gate`, `124-critic-reasons` | Safe run directory names, checks of the run state, and units that no longer get stuck |
| `jboiie/config-dependent-reachability` | A setting that is off does not remove the path to a defect |
| `luizrabelo/fix/example-pins` | Example workflows pin actions to a commit |
| `ege-arhan/fix-run-agents-exit-status` | Record of a fix that upstream already has; no change of files |
| `Pioneer113/fix/quick-hunter-return-v2` | One bounded retry of a malformed hunter reply |
| `flipcyde101/fix/158-artifact-promotion` | `promote-artifacts.cjs`, the promotion procedure as a script |
| `tunnabri-ops/fix/248-levels-leaf-module` | Severity levels in their own module |
| `ppcvote/feat/sarif-export` | `findings-to-sarif.cjs` for the six-phase audit; it now reads its input without following links |
| `LavanyaL-forbes/docs/sync-recent-subsystems`, `pyojeonglim/docs/link-domain-companions-from-skill` | Documentation, and a test that `SKILL.md` links each reference file |

## Rewritten from other forks

| Source | Used here |
|--------|-----------|
| `luizrabelo/fix/run-agents-env-binary` (`7ca04a6`) | The agents get an allowlisted environment, not every credential of your shell. This version names the model providers, keeps proxy and CA settings, and adds `--env` |
| [Stratington/security-audit-skill](https://github.com/Stratington/security-audit-skill) (`78d111a`) | The secret formats of `check-redaction.cjs`, and the false-positive precedents as a base of part `CALIBRATION` of `prompt-parts.md` |
| [Sander-Felippe/security-audit-extended](https://github.com/Sander-Felippe/security-audit-extended) (`b65337d`) | Calibration that only lowers a severity, the attacker position as a boundary and not a protocol, and "a failed build is not a refutation". That fork took the method from [google/mantis](https://github.com/google/mantis) (Apache-2.0). No text of Mantis is copied here |

Stratington's fork is MIT with these notices: Copyright (c) 2025-2026 Cloudflare, Inc.; Copyright (c) 2025 Anthropic; Copyright (c) 2026 Franz Bruckhoff (Stratington Systems).

## Looked at and left out

| Fork | Reason |
|------|--------|
| Change-review mode of Stratington | Upstream has diff review, with more checks |
| Threat model, history, and chain phases of Sander-Felippe | Upstream now has its own; two versions would conflict |
| preventor-sec | Its evidence rules are in upstream now; the rest is for PHP, Drupal, and Node |
| PHP, Laravel, Filament, and TYPO3 rules | Not the languages of this fork |
| `saddadnabbil` supply-chain additions | Lists of campaigns and CVEs that were not verified and that go out of date |
| `luizrabelo/fix/threat-model-authority` | Contradicts the design of upstream, where the threat model of the repository can exclude findings |
| Active validation against live systems (`rigorly`) | This skill does not touch deployed systems |
| Automatic sync with upstream (`AA-anon`) | It replaces the whole tree, so it would delete the changes of this fork |
| Large pattern scanners, and ports to other harnesses | Many false positives, or replaced by upstream |
