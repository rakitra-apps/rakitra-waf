# Website

[Rakitra WAF documentation](../README.md) › [Development](README.md)

`https://waf.rakitra.app` has a landing page and this documentation. Its code is in `website/`. It uses [Astro](https://astro.build/) and [Nimbus](https://nimbus-docs.com/), the framework of the Cloudflare documentation, and looks similar on purpose.

## Commands

Run these in `website/`:

| Command | What it does |
|---|---|
| `pnpm install` | Installs the packages |
| `pnpm dev` | Shows changes to the website at once, at `http://localhost:4321`. The search only works after a build |
| `pnpm run sync` | Copies `docs/` again. Run it in a second terminal when you change a page while `pnpm dev` runs |
| `pnpm check` | Checks the types |
| `pnpm build` | Builds everything into `website/dist`. Fails when a link leads to nothing, or when a page loads something from another server |
| `pnpm preview` | Shows the finished build, with search |

## Change the documentation

Only change the files in `docs/`. They are written for GitHub, and `website/scripts/sync-docs.js` makes the pages of the website from them:

- The first heading becomes the title, and the first paragraph the description for search engines.
- The line with `Previous` and `Next` at the end decides the order of the menu. Every page has to be reachable with `Next`, or the build fails. When you add a page, change the links of the page before and after it too.
- Links to other pages of `docs/` stay on the website. Links to other files of the repository lead to GitHub.
- The date of the last change comes from Git.

Callouts such as `> [!NOTE]` and `mermaid` diagrams work on both.

## Where the landing page gets its facts

| What | Where it comes from |
|---|---|
| Version | `Cargo.toml` |
| Features, and the note about how new it is | `README.md` |
| World map | `web/src/lib/world.ts` |
| Pictures of the web panel | `docs/images/` |
| Logo and icon | `web/public/` |

The build fails when the parts of `README.md` are not found. The commands on the page are written in `website/src/components/landing/`, so change them when the installation changes.

The traffic on the world map is made up, and labeled as an example. Attacks and normal requests come from every country equally often, so that it accuses nobody. It stops when it is not visible, and is a still picture for people who asked their system for less motion.

## Folders

| Folder in `website/` | What is in it |
|---|---|
| `src/pages/` | The addresses of the website |
| `src/components/landing/` | The parts of the landing page |
| `src/components/`, `src/layouts/` | The header, footer, and layout of a page of the documentation |
| `src/components/ui/`, `src/styles/` | Small parts and styles, mostly copied from Nimbus and Cloudflare Docs. [Their licenses](../../website/LICENSE-nimbus) are MIT |
| `src/markdown/` | Callouts and diagrams |
| `scripts/` | Copies the documentation, and checks the links |

The version of Nimbus is fixed, because it is before 1.0 and small updates can break something. Look at the website before you merge a newer one.

## Publish

The workflow `publish` builds the website for every release, adds the install script and the package repositories, and replaces everything on GitHub Pages. So the documentation on the website belongs to the newest version. To publish a change earlier, start the workflow by hand from `main`: `gh workflow run publish.yml --ref main`.

---

Previous: [Web panel](web-panel.md) · Next: [Releasing](releasing.md)
