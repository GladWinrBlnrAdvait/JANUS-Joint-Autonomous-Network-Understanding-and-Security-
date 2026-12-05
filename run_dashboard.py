"""
Start the JANUS dashboard (a local web page for demonstrating the pipeline).

    python run_dashboard.py              # opens http://127.0.0.1:8750 in your browser
    python run_dashboard.py --port 9000 --no-browser

Press Ctrl+C in this window to stop it.
"""

import argparse
import webbrowser

from dashboard.server import make_server


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    try:
        server = make_server(args.port)
    except OSError:
        raise SystemExit(f"Port {args.port} is already in use. Close the other dashboard, or try: "
                         f"python run_dashboard.py --port {args.port + 1}")
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"JANUS dashboard running at {url}  (this computer only; Ctrl+C to stop)")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
