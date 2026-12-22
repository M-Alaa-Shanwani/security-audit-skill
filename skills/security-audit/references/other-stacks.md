# Other Stacks — Quick Maps

Use with the generic controls in controls.md when the project is not .NET/Angular. Patterns are ripgrep regexes; hits are leads.

## Node.js / Express / NestJS

| Control | Pattern / where |
|---------|-----------------|
| AC-01/02 | Routes without auth middleware; NestJS `@UseGuards`, `@Public()`, global `APP_GUARD` |
| AU-05 | `jwt.verify\(` without `algorithms:`; `jwt.decode\(` used for auth = FAIL; `ignoreExpiration: true` |
| IN-01 | `query\(\`.*\$\{`, `.query\(".*" \+`, `sequelize.query\(` with interpolation, `\$where`, `\$regex` from input |
| IN-03 | `child_process`, `exec\(`, `execSync\(`, `eval\(`, `vm.run` |
| IN-04 | `res.sendFile\(`, `fs.readFile\(` with `req.` |
| CF-02 | `helmet\(\)` must be `app.use`d |
| CR-03 | `Math.random\(` for tokens/OTP |
| CR-04 | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED` |
| RL-01 | `express-rate-limit`, `@nestjs/throttler` |
| RL-02 | `express.json\(\{ limit` |
| Prototype pollution | `Object.assign\(.*req.body`, `_.merge\(.*req.body`, old lodash |

## Python (Django / Flask / FastAPI)

`DEBUG = True`, `SECRET_KEY = "`, `ALLOWED_HOSTS = ['*']`, `cursor.execute(f"`, `.raw(` with f-strings, `|safe`, `mark_safe`, `pickle.loads`, `yaml.load(` without SafeLoader, `subprocess.*shell=True`, `verify=False`, `@csrf_exempt`, FastAPI routes without `Depends(` auth.

## Java (Spring)

`permitAll()` scope, `csrf().disable()` with cookie sessions, `createQuery(".*" +`, `Statement.execute`, `ObjectInputStream`, `@CrossOrigin("*")`, `management.endpoints.web.exposure.include=*`, `@PreAuthorize` missing on admin controllers.

## PHP (Laravel)

`APP_DEBUG=true`, `DB::raw(` / `whereRaw(` with input, `{!! !!}` Blade output, `$request->all()` into `create(` (mass assignment, check `$fillable`/`$guarded`), `unserialize(`, `eval(`, `shell_exec(`.

## React / Vue (frontend equivalents of security-angular)

`dangerouslySetInnerHTML`, `v-html`, `href={user...}` with `javascript:` URLs, tokens in `localStorage`, `REACT_APP_*`/`VITE_*` env vars holding secrets (all bundled to the client), `axios` interceptors adding tokens to every origin.
