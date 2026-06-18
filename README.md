# Process Monitor Pro

Local process observability dashboard written in Python.

The app monitors one executable by name and shows live process behavior in a browser: CPU, memory, disk I/O, network connections, open files, child processes, threads, loaded modules, alerts and timeline events. It is useful for learning process internals, checking suspicious behavior during local testing, and demonstrating practical systems/security tooling.

This is not an antivirus or an EDR. It does not block execution. It makes process activity visible so it can be inspected.

## Highlights

- Real-time web dashboard served by the Python standard library.
- Process collection through `psutil`, including resources, connections, files, children, threads and memory maps.
- Bounded in-memory history for charts and recent events.
- Suspicious indicator checks for sensitive file paths, common remote-access ports and unusual network destinations.
- JSON export for a captured monitoring session.
- Test driver that simulates file activity, network activity, CPU pressure, memory allocation and child processes.
- Conservative local defaults: the server binds to `127.0.0.1` and environment variables are hidden unless enabled in settings.

## Tech Stack

- Python 3.10+
- `psutil`
- Built-in `http.server`
- HTML, CSS and vanilla JavaScript embedded in the app

The project intentionally avoids a frontend build step. That keeps the monitor easy to run on a fresh machine and makes the Python process collector the center of the codebase.

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Open `http://localhost:8888` if the browser does not open automatically.

On Linux/macOS, activate the environment with:

```bash
source .venv/bin/activate
```

## Monitor a Process

Start the UI and choose a process from the dashboard, or pass the executable name from the terminal:

```bash
python main.py --process python.exe --autostart
```

Useful options:

```bash
python main.py --help
python main.py --process notepad.exe --interval 1
python main.py --host 127.0.0.1 --port 8888 --no-browser
python main.py --no-ui --process python.exe
```

To expose the UI to another machine on a trusted network, pass `--host 0.0.0.0`. Do that only when you understand what data the monitor can show.

## Test Driver

The test script creates controlled process activity so the monitor has something to capture.

```bash
python test_monitor.py --name
python test_monitor.py --list
python test_monitor.py --start
python test_monitor.py --start --fast
python test_monitor.py --test cpu
```

A typical local demo:

```bash
python main.py --autostart --process python.exe
python test_monitor.py --start
```

Some network tests connect to public DNS endpoints. If your network blocks those connections, those specific checks can fail without meaning the monitor itself is broken.

## API

The browser UI uses a small local JSON API:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/state` | Current monitor state, charts, alerts and process snapshot |
| `GET` | `/api/system` | Host CPU, memory, disk and network summary |
| `GET` | `/api/processes` | Process list for target selection |
| `GET` | `/api/export` | JSON export of the current session |
| `POST` | `/api/start` | Start monitoring a target process |
| `POST` | `/api/stop` | Stop monitoring |
| `POST` | `/api/settings` | Save UI and collection settings |

## Project Structure

```text
.
|-- main.py              # Process collector, HTTP API and web dashboard
|-- test_monitor.py      # Activity simulator used for local validation
|-- requirements.txt     # Runtime dependency list
`-- .github/workflows/   # Basic GitHub Actions checks
```

Runtime logs are written to `logs/` and local settings are saved to `monitor_settings.json`. Both are intentionally ignored by Git.

## What This Demonstrates

- Working with operating-system process APIs through `psutil`.
- Designing a local monitoring loop with thread-safe state.
- Turning raw process telemetry into readable UI state.
- Handling privacy-sensitive data with safer defaults.
- Building a useful project without relying on a large framework.
