# Contributing detection rules

Edit [suspicious-rules.js](./suspicious-rules.js) to change what Logscope flags in **Suspicious requests**. Open or refresh `index.html` to try your changes locally. No build or server is required.

## Add a filename or extension

If an existing category fits, add a literal string to its `names` or `extensions` list. Include the leading dot for extensions. For example, adding `'.db'` to the backup rule would flag `/archive/site.db` but leave `/docs/site.db.html` alone.

For a new category, paste an object like this inside the array:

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

- **reason** is a unique English label shown in the table.
- **names** matches complete path segments or sequences of segments, including directory names.
- **extensions** matches literal suffixes. A match in either list is enough.
- **except** skips an exact path for this rule only. A suspicious query parameter or another rule can still flag the request. Keep site-specific exceptions in your local copy.
- **pattern** is an optional JavaScript regular expression for cases the lists cannot express. Avoid global or sticky flags and expensive backtracking.
- **match** and **ignore** are example request targets for automated tests. Include a realistic near miss.

Logscope checks the request target, including query parameters. It decodes percent escapes up to twice, converts backslashes to slashes and compares lowercase text. A request can match several rules. A match alone does not establish that a file was disclosed.

## Cloudflare defaults

Use `review` (the default) to list a path unchecked, `select` to check it automatically, or `exclude` to keep it out of generated expressions. Only direct, unambiguous paths are eligible. A match in a query alone must never block the whole endpoint. If several rules match the path directly, any `select` rule can preselect it.

## Check your change

Run `node --test parser.test.cjs` with Node.js 22 or later. The suite picks up every rule automatically. Use synthetic paths in tests and pull requests. Explain what the rule catches and which legitimate traffic might match.
