# Web panel

[Rakitra WAF documentation](../README.md) › [Development](README.md)

The panel is in `web/`. It uses Svelte 5, TypeScript, Vite, and Tailwind CSS 4. The finished files become part of the program, so a server needs nothing else.

## Commands

Run these in `web/`:

| Command | What it does |
|---|---|
| `pnpm install` | Installs the packages |
| `pnpm build` | Builds the panel into `web/dist`. Fails when the JavaScript for the first page is larger than 200 KB compressed. Also collects the licenses of the libraries in `web/dist/.vite/licenses.txt` |
| `pnpm check` | Checks the types. A warning counts as an error |
| `pnpm test` | Runs the tests |
| `pnpm api` | Makes the types for the API again from `openapi.json` |
| `pnpm dev` | Shows changes at once. See below |

## See your change

1. Start a server from source, as in [Run it while you work](README.md#run-it-while-you-work).
2. In a second terminal, start the development server:

   ```sh
   cd web && pnpm dev
   ```

3. Open `http://localhost:5173` and sign in. It uses the API of the server on `127.0.0.1:9180`, and shows a change to a file at once.

At the end, look at the finished panel too, because its security rules are stricter. Run `pnpm build`, and open `http://127.0.0.1:9180`. A debug build of the server reads the panel from `web/dist` when a page is opened, so it does not need a restart.

## Where things are

| Place | What is in it |
|---|---|
| `src/pages/` | One file for each page |
| `src/lib/components/` | Parts that several pages use |
| `src/lib/navigation.ts` | The menu, and the permission that each item needs |
| `src/lib/api/client.ts` | Calls to the API |
| `src/lib/languages/` | Translations |
| `src/app.css` | Colors, type, and spacing |
| `tests/` | Tests |

## Texts and translations

Write every text in English in the code, inside `t()`:

```svelte
<Button>{t('Save')}</Button>
<p>{t('Backup made: {name}.', { name: file.name })}</p>
```

For a number, `n()` takes a text for one and a text for many:

```ts
n(count, '{count} event', '{count} events')
```

The English text is also the key in `src/lib/languages/`, in `id.json` (Indonesian), `zh.json` (Chinese), `ru.json` (Russian), and `hi.json` (Hindi). Each file has two parts:

| Part | What is in it |
|---|---|
| `panel` | The texts of the panel. All of them must be there, and none that is no longer used |
| `server` | Sentences of the server, with `{1}` where it puts a value |

`pnpm test` fails when a text is missing or left over, or when a translation lost a value such as `{name}`. When you add an English text, add it to all four files.

The server always answers in English. The panel translates the sentences that it knows, and shows others as they are. If you add a sentence to the server that people see in the panel, add it under `server`.

Words of reports are in another place: `crates/rakitra-control/src/report/words/`, with one file for each language.

## Colors

The colors are variables at the top of `src/app.css`, once for light and once for dark. Use the names, such as `text-danger` or `bg-card`, and no fixed values, so both themes stay correct. A color never stands alone: badges also have a word or symbol, for people who cannot tell the colors apart.

## Change the API

The API is described by the Rust code, and `web/openapi.json` is made from it. After a change to a route or its data:

```sh
UPDATE_OPENAPI=1 cargo test -p rakitra-control
cd web && pnpm api
```

The first command writes `web/openapi.json`. The second makes `src/lib/api/schema.d.ts` from it, so `pnpm check` finds every place in the panel that no longer fits. Commit both files. Update the page in [`docs/api/`](../api/README.md) too.

A new route has to name the permission it needs with `only(scope, ...)`, and a route that changes something writes to the audit log.

## Security rules

The panel may only load its own files. Its Content Security Policy refuses scripts, styles, and pictures from other places, and also files that are written into the page as `data:` addresses. That is why the build keeps small files separate. Text from requests is always shown as text, never as HTML, because an attacker wrote it.

---

Previous: [Testing](testing.md) · Next: [Website](website.md)
