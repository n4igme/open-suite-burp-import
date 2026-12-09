# Burp project import — an Open Suite extension

Imports the Proxy history out of a Burp Suite project file (`.burp`) into
[Open Suite](https://github.com/open-web-security/open-suite), so an engagement
that already exists in a project file does not have to be re-driven through the
proxy to be worked on in Open Suite.

This is an extension, not a change to the core. The format is proprietary and
was reverse engineered from published notes, so it lives in a jar the user
chooses to load rather than in the suite itself. The suite's own history table
only shows traffic labelled `proxy`, so imported exchanges are shown in the
extension's tab, in the Logger (tool column `burp`) and in the Target site map.

## Install

1. Build (below) or take a release jar.
2. In Open Suite: **Extensions → Installed → Add**, and pick `burp-import.jar`.
3. The **burp import** tab appears. If you want it back after a restart, tick
   the row's **Auto-reload** box and **Automatically reload extensions on
   startup** in Settings.

## Use

**burp import → Import project file…**, or the **Burp import** menu in the menu
bar. The tab logs what was read: project name, schema, exchanges, how many
carried response bytes, and how many had a streamed response.

## What it reads

A `.burp` file is an append-only object heap: a 72-byte big-endian header,
self-describing objects whose fields are found by ID, length-framed byte
records, and chunked collections. Field IDs are looked up rather than byte
positions assumed, which is what lets one reader serve the schemas real projects
use.

Each exchange comes out with:

- the **exact request and response bytes** Burp stored — nothing is
  re-serialised, so a malformed request in the original stays malformed;
- its **service** — host, int32 port and TLS flag — read from the service
  object the item points at, so an https exchange on a non-443 port keeps its
  scheme instead of being guessed from the port number.

The file is mapped in 512 MiB windows and walked as a stream, so a
multi-gigabyte engagement opens with the default heap; the reader never holds
every message at once, and the suite's store offloads bodies as they arrive.

**Not imported:** Repeater tabs, Intruder configuration and results, Scanner
issues, Collaborator DNS/SMTP. A streamed response (Server-Sent Events) has no
raw bytes in the format; those exchanges import with an empty response and are
counted in the tab's log rather than aborting the file.

## Build

Needs Java 25 and an Open Suite jar to compile against, because the tool
contract lives in it:

```sh
SUITE_JAR=/path/to/opensuite.jar ./build.sh    # -> dist/burp-import.jar
SUITE_JAR=/path/to/opensuite.jar ./test.sh
```

`test.sh` builds the jar, compiles the tests, and runs `Selftest`, which:

- checks the tool contract: name, one tab, one menu item;
- imports a **synthetic** project written by `BurpFixture` — a real object
  heap (header, descriptor tables, framed records, chunked collections, service
  objects) so no proprietary sample is committed or needed — and asserts the
  bytes, the service and the `burp` label landed in the store;
- checks a file that is not a project is refused and adds nothing;
- checks the jar carries none of the suite's classes, names its entry point in
  `META-INF/services/opensuite.core.ToolModule`, and **loads through Open
  Suite's own `ExtensionLoader`** as a tool with its tab built off the event
  thread.

Last run against an Open Suite jar built from upstream `main`: **19 checks, 0
failed**.

Real files, counts only (never a request):

| file | schema | size | exchanges | with responses | time |
|---|---|---|---|---|---|
| `2025-07-28.burp` | 213 | 4 MB | 61 | 61 (544 KB) | 13 ms |
| `2026-04-27.burp` | 221 | 16 MB | 257 | 255 (4.75 MB) | 36 ms |
| `2026-09-10.burp` | 227 | 16 MB | 359 | 351 (4.07 MB) | 44 ms |
| `2025-06-26.burp` | 222 | **1.6 GB** | 7,369 | 7,063 (1.53 GB) | 3.9 s |

`RealProjectCheck` imports a real project file and prints counts only — schema,
sizes, exchanges, response bytes — never a request, because an engagement's
hosts are the client's:

```sh
java -Djava.awt.headless=true -cp "$SUITE_JAR:build/classes:build-tests" \
     n4igme.opensuite.burpimport.test.RealProjectCheck /path/to/engagement.burp
```

## Layout

```
src/n4igme/opensuite/burpimport/BurpProjectReader.java   the format reader
src/n4igme/opensuite/burpimport/BurpImportTool.java      the ToolModule (tab, menu, import)
src/META-INF/services/opensuite.core.ToolModule          names the entry point
test/                                                   fixture, selftest, real-file check
```

## Credit

The format was documented publicly; this reader is an independent
implementation of it and includes no code from either project. See `CREDITS.md`.
