# Local traffic report

This tool runs on the operator's machine; it is not copied into the nginx image.
It reads nginx combined logs and optionally the separately enabled browser debug
log. It does not navigate the site or change the deployment.

| Option | Result |
| --- | --- |
| `--summary` | Compact campaign/session/activity counters |
| `--debug` | Add detailed browser packets to the report |
| `--netcup` | Read logs using the consuming application's existing pinned SSH configuration |
| `--format json` | Machine-readable output |

From the consuming application's root:

```sh
python3 nginx/tools/traffic/analyze-access-log.py --netcup --summary
python3 nginx/tools/traffic/analyze-access-log.py --netcup --debug
```

The current working directory supplies the existing application credential and
asset paths. `--ssh-config` and `--assets` can select them explicitly. No
credential belongs in this repository. See `--help` for time-window options.

Sessions and actions are inferred from observed requests. An Instagram user agent
alone does not prove a paid click. No further HTTP activity does not prove that
there was no click, rendering or reading. Browser debug is independent and off by
default.

```sh
python3 -B -m unittest discover -s tools/traffic -p 'test_*.py'
```

## Campaign summary

Use fixed channel, medium and campaign codes in a public link, for example
`/hu/dating?utm_source=ig&utm_medium=paid_social&utm_campaign=hu_dating_01`.
Never put contact data, credentials, IDs or free text in these fields.
Only explicitly selected campaign codes appear in the report.

```sh
python3 nginx/tools/traffic/analyze-access-log.py --summary --campaign hu_dating_01 access.log
```

The first landing request supplies the source for that session. An external
browser visit shortly after an embedded one on the same network is a possible
handoff. It is counted as another visit. The report cannot identify a person
or prove that the two visits belong together. Redirects that lose tags may
lose attribution too.

The Go backend defaults to measurement off. Before enabling
`MYSCOUTEE_CAMPAIGN_MEASUREMENT=true`, review the disclosure, consent
requirements, access controls and retention for the deployment. This flag
controls server outcomes only. It adds no cookies, browser requests or consent
prompt. Ordinary access logs still contain IP addresses and browser details.
Keep raw logs restricted and share only aggregate counts.

With the matching gateway, Go records an accepted demo, returning or newly
registered login, onboarding completion and saved ratings as fixed internal
outcomes. The gateway strips that header from the response. Activation needs
a new login, onboarding completion and then a saved rating or successful
group or event join request in order, within the same session. A successful
join request can still require approval or payment. A logout or another login
ends the sequence. Each session counts at most once as activated. Older
logs and deployments with outcomes disabled cannot establish conversions.
