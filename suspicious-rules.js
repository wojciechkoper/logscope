// Edit this list to change what appears in Suspicious requests.
// See CONTRIBUTING.md for examples. Run: node --test parser.test.cjs
const suspiciousRules = [
	{
		reason: 'Path traversal',
		pattern: /(?:^|[=/])\.\.(?:\/|$)/,
		cloudflare: 'exclude',
		match: '/download?file=../private',
		ignore: '/docs/version..html',
	},
	{
		reason: 'Environment file',
		pattern: /(?:^|[=/])\.env(?:[._-][\w.-]*)?(?=[/?&#;]|$)/,
		cloudflare: 'select',
		match: '/app/.env.local',
		ignore: '/app/.environment',
	},
	{
		reason: 'YAML file',
		extensions: ['.yml', '.yaml'],
		except: [],
		cloudflare: 'select',
		match: '/config/settings.yaml',
		ignore: '/docs/settings.yaml.html',
	},
	{
		reason: 'Source map',
		extensions: ['.js.map', '.mjs.map', '.cjs.map', '.css.map'],
		cloudflare: 'review',
		match: '/assets/app.js.map',
		ignore: '/assets/app.js',
	},
	{
		reason: 'Repository metadata',
		names: ['.git', '.svn', '.hg'],
		cloudflare: 'select',
		match: '/.git/config',
		ignore: '/.github/about',
	},
	{
		reason: 'Sensitive file',
		names: [
			'.htpasswd',
			'.npmrc',
			'id_rsa',
			'credentials.json',
			'.aws/credentials',
			'etc/passwd',
			'etc/shadow',
		],
		extensions: ['.pem', '.key'],
		cloudflare: 'select',
		match: '/private/credentials.json',
		ignore: '/images/keyboard.png',
	},
	{
		reason: 'Backup or database',
		extensions: ['.sql', '.sql.gz', '.bak', '.sqlite', '.sqlite3'],
		cloudflare: 'select',
		match: '/archive/db.sql.gz',
		ignore: '/archive/db.sql.txt',
	},
]
