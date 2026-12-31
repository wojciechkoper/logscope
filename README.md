# Logscope

**Explore server logs in your browser. Your files stay on your machine.**

Drop an access log into Logscope to see when traffic spiked, which requests failed, and which IPs tried to read sensitive files. Click any entry to see the original log line and the events around it.

[Quick start](#quick-start) · [Features](#features) · [Log formats](#log-formats) · [Custom rules](#custom-rules) · [Contributing](./CONTRIBUTING.md)

## Quick start

Download the repository using **Code → Download ZIP** and extract it, or clone it with Git.

```sh
git clone https://github.com/wojciechkoper/logscope.git
cd logscope
```

Open `index.html` in your browser. Keep the JavaScript and CSS files in the same folder. There are no packages to install, no build step, and no server to start.

### Try the built-in investigation

Logscope opens with 1,513 synthetic log entries. Select **Suspicious requests**, then **Group by IP**. You'll see eight requests from three addresses.

| Source IP | Attempts | Distinct targets |
| --- | ---: | ---: |
| `203.0.113.42` | 4 | 3 |
| `198.51.100.18` | 3 | 3 |
| `2001:db8::7` | 1 | 1 |

Click `203.0.113.42` to see why four attempts produced only three distinct targets. The same address requested `/.env` twice, alongside `/config.yml` and `/.git/config`. Open an occurrence to inspect the surrounding activity.

To explore your own traffic, drag a file onto the page or choose **Open file**. Need a log first? **Get access.log** has copyable commands for Apache and Nginx, including a way to fetch just the last 10,000 lines.

## Features

| View | What you can do |
| --- | --- |
| **All logs** | Click a bar on the activity chart to narrow the time range. Filter by log level or HTTP status class, search with `/`, and group repeated entries. |
| **Suspicious requests** | See why a request matched, inspect the source IP, and sort IP groups by attempt count. Built-in rules cover environment files, repository metadata, backups, source maps, and more. |
| **Cloudflare rules** | Review detected paths and copy an expression for a temporary IP rate limit or an immediate path block. The setup guide adapts to your selected plan. You deploy the rule yourself in Cloudflare. |

A flagged request tells you what someone asked for. Check the response before concluding that a file was exposed. For example, a `301` records a redirect. Look for the follow-up request to see what happened next.

## Log formats

| Format | What Logscope reads |
| --- | --- |
| Apache Common and Combined, including compatible Nginx logs | Source IP, timestamp with UTC offset, request, status code, and response size |
| Plain text (`.log`, `.txt`) | Timestamps, levels such as `INFO` and `ERROR`, bracketed service names, and messages |
| JSON Lines (`.jsonl`, `.ndjson`) | One JSON object per line, with fields such as `timestamp`, `level`, `service`, `message`, `method`, and `path` |

Logscope parses UTF-8 files locally in a Web Worker. It accepts one file at a time, up to **25 MiB** and **200,000 entries**. Timestamps are displayed in UTC. If the file has no recognized timestamps, the chart follows file order.

IP grouping uses the addresses recorded in the log. Behind a reverse proxy, those may be proxy addresses. Entries without an IP stay separate.

## Custom rules

All detection rules live in [suspicious-rules.js](./suspicious-rules.js). For a new filename or extension, add a string to an existing rule's `names` or `extensions` list. No regular expression is required.

To create a category, add this object inside the `suspiciousRules` array, before the closing `]`.

```js
{
	reason: 'Private export',
	names: ['private-export.csv'],
	extensions: ['.internal.csv'],
	except: ['/examples/demo.internal.csv'],
	cloudflare: 'review',
	match: '/reports/accounts.internal.csv',
	ignore: '/examples/demo.internal.csv',
},
```

This flags files named `private-export.csv` and files ending in `.internal.csv`. The exact path in `except` is public in this example. Other rules still apply to it.

The `cloudflare` field controls how eligible paths appear in the rule builder. Use `review` to leave them unchecked, `select` to preselect them, or `exclude` to keep them out of generated expressions.

### Test your rule

Refresh Logscope after saving your change. Save these two lines as `example.log` and drop the file into the app.

```text
192.0.2.10 - - [12/Jun/2026:14:00:00 +0000] "GET /reports/accounts.internal.csv HTTP/1.1" 403 0
192.0.2.10 - - [12/Jun/2026:14:00:01 +0000] "GET /examples/demo.internal.csv HTTP/1.1" 200 512
```

**All logs** should show both entries. **Suspicious requests** should show only the first, labeled **Private export**.

The test suite automatically checks each rule's `match` and `ignore` examples. Run it from the repository root with Node.js 22 or later.

```sh
node --test parser.test.cjs
```

## Contributing

Found a missed detection or a false positive? Read [CONTRIBUTING.md](./CONTRIBUTING.md) for the matching rules, exception handling, and pull request guidance. Include a small synthetic example that reproduces the issue so others can test it without access to your production logs.
