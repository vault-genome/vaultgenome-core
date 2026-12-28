# Diagrams

| File | Where it stands | What it shows |
| - | - | - |
| [`architecture-overview.svg`](architecture-overview.svg) | The repository's front page | A person's window, the servers of a fleet, the three custodians of the key, and the signed log |

The other drawings of this repository are text beside the page they belong to.

A drawing here is an SVG written by hand: it needs no tool to build, a change
of it can be read in a review, and it looks the same on every page.

- It says what a person can do and what happens, in words anybody knows, and
  nothing the product does not do. A change of the product that makes a
  drawing untrue changes the drawing in the same pull request.
- The colours, the letters and the rounded tiles are those of the console
  (`cmd/vgconsole/ui`) and the site: `#fbfbfd` paper, `#1d1d1f` ink,
  `#6e6e73` for what is said beside, `#0071e3` for what works, `#d70015` for
  the stop.
- `<title>` and `<desc>` tell in words what is drawn.
