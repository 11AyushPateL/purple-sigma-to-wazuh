# sigma2wazuh

Convert a defined subset of [Sigma](https://github.com/SigmaHQ/sigma) rules into
[Wazuh](https://wazuh.com/) XML rules — and **refuse loudly** when a rule uses something the
converter cannot express faithfully.

Most Sigma-to-X converter scripts drop what they do not understand. That is the dangerous
failure mode for detection engineering: the rule deploys, looks healthy, and simply never
fires on the condition you thought you had. This tool reports every unsupported feature per
file and exits non-zero, so a partial conversion is visible in CI instead of in an incident.

```
sigma rules     : 3
wazuh rules     : 4
id range        : 100000-100003
parent sid      : (none - set before deploying)
written         : out/wazuh_sigma.xml
```

## Why the translation is not 1:1

Wazuh and Sigma do not have the same execution model, so the mapping is explicit:

| Sigma | Wazuh | Consequence |
| --- | --- | --- |
| Several `<field>` in one rule | Implicit **AND** | Matches Sigma's implicit AND across different fields |
| `1 of them` | **One rule per selection**, adjacent IDs | Wazuh has no `<or>` element; a single rule cannot express it |
| `condition: selection` | One rule | Direct |
| `all of them` | One rule, all fields merged | Direct |
| `contains` / `startswith` / `endswith` | `type="pcre2"` with anchors | Wazuh matches the **whole** field value, so a bare value is an exact match only |
| Two values on one field | One `pcre2` pattern with `\|` alternation | Two `<field>` elements would be ANDed and never match |
| `EventID: 4625` | `<field>4625</field>` | Exact match, no regex overhead |
| `level: high` | `level="11"` | See the level table below |

Levelling follows the default Wazuh severity scale:

| Sigma | Wazuh |
| --- | --- |
| informational | 3 |
| low | 5 |
| medium | 8 |
| high | 11 |
| critical | 14 |

## Supported subset

Deliberately narrow and stated up front, because a converter is only useful if its limits are
known:

- **logsource** `product: windows`; categories `process_creation`, `file_event`,
  `network_connection`, `registry_event`; services `security`, `sysmon`, `powershell`
- **condition**: `selection`, `1 of them`, `all of them`
- **field modifiers**: `contains`, `startswith`, `endswith`, `all`
- **levels**: `informational`, `low`, `medium`, `high`, `critical`

Anything else is a per-file error: `|base64offset`, `near`, `|re`, `count()`, `2 of them`,
`and`/`not` combinations, and unmapped field names all fail with a message that says what to
do about it. Field names must be added to `FIELD_MAP` on purpose — the converter will not
guess a Wazuh field path for you.

## Install

```bash
pip install -r requirements-dev.txt
```

Requires Python 3.10+.

## Use

```bash
python -m sigma_wazuh rules/ -o out/wazuh_sigma.xml
```

Options:

| Flag | Default | Notes |
| --- | --- | --- |
| `-o, --output` | `out/wazuh_sigma.xml` | Parent directories are created |
| `--id-base` | `100000` | Wazuh reserves IDs below 100000; lower values are rejected |
| `--parent-sid` | none | Emits `<if_sid>` on every rule — only set it after verifying the parent in your own ruleset |
| `--quiet` | off | Suppress the console summary |

Exit codes: `0` everything converted, `1` some rules failed and were skipped, `2` nothing
converted or an input error. A CI job that treats non-zero as failure therefore catches
silent rule loss.

## Example

Input (`rules/win_powershell_encoded.yml`, verbatim detection block):

```yaml
title: PowerShell Encoded Command Execution
id: 5d6a4e2c-3b71-4f0a-9c1e-8a2f7b6d1c90
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
      - ' -e JAB'
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
```

Output:

```xml
<rule id="100001" level="11">
  <description>PowerShell Encoded Command Execution</description>
  <field name="win.eventdata.image" type="pcre2">(?i)(?:.*\\powershell\.exe$)|(?:.*\\pwsh\.exe$)</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(?:.*\ \-enc\ .*)|(?:.*\ \-EncodedCommand\ .*)|(?:.*\ \-e\ JAB.*)</field>
  <mitre>attack.execution attack.t1059.001</mitre>
  <!-- sigma: 5d6a4e2c-3b71-4f0a-9c1e-8a2f7b6d1c90 | level: high | source: win_powershell_encoded.yml -->
</rule>
```

`Image` and `CommandLine` both appear as `<field>`, so Wazuh **ANDs** them: the image must end
with a PowerShell binary *and* the command line must contain one of the three switches.

## Before you deploy

1. **Set a parent rule.** Generated rules carry no `<if_sid>`/`<if_group>` by default. Without
   one they evaluate against every decoded event rather than only Windows eventchannel events
   — attach them to your verified parent, or scope them with `<decoded_as>`/`<if_group>`.
2. **Check the decoder field names.** `FIELD_MAP` targets the stock Windows decoders
   (`win.eventdata.*`, `win.system.*`). Custom decoders need their own mapping.
3. **Test against real events**, not just the Sigma test cases. A `pcre2` field that matches in
   Python may behave differently under Wazuh's PCRE2 build.
4. **Tune before alerting.** `level="11"` on a noisy rule is a pager storm; run it in a
   low-severity group for a few days first.

## Tests

```bash
python -m pytest      # 32 tests
python -m ruff check .
```

The suite covers field mapping, modifier rejection, PCRE2 anchoring, XML escaping (values
containing `<`, `&`, and `--`), `1 of them` ID allocation, exit-code behaviour, and a
round-trip that re-parses the generated document with `ElementTree`.

## Limitations

- **Windows only.** Linux and macOS logsources are rejected, not approximated.
- **No aggregation** (`count()`/`near`), no `|re`, no `|base64offset`, no `2 of them`.
- **No logsource→Wazuh-decoders mapping.** The converter does not choose `<decoded_as>` for
  you; that mapping is environment-specific and guessing it produces rules that never fire.
- **No rule correlation.** Wazuh composite rules (`<if_matched_sid>`) have no Sigma
  equivalent and are not generated.
- **`level` is a blunt instrument.** Sigma levels assume a scoring model Wazuh does not
  share; treat the mapping as a starting point for tuning, not a finished severity.
- **Rule IDs are positional.** They are allocated sequentially from `--id-base`, so adding a
  rule in the middle of a directory shifts the IDs of everything after it. Pin the base per
  rule set and keep the output under version control.

## License

MIT — see [LICENSE](LICENSE).
