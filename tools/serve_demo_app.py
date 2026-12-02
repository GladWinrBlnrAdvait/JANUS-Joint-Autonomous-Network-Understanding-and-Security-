"""
Serve the plain Python functions of a demo app over HTTP so JANUS can run DAST
and fuzzing against them.

    python tools/serve_demo_app.py --path samples/demo-app --port 5000

Every public function defined in the .py files of that folder becomes an
endpoint:  /<function_name>?<arg>=<value>   (GET query or POST form).
Values are converted using the function's type annotations; a value that cannot
be converted gets a 400 (like a web framework), a missing required argument gets
a 400, and an exception raised BY the function gets a 500 with its traceback
(like a framework in debug mode; use --no-traceback to hide it).

SAFETY: the sample code is deliberately vulnerable, and DAST/fuzzing will really
call it with hostile input (path traversal strings, shell metacharacters, huge
values). This server therefore only binds to the loopback interface; run it in
your isolated lab VM or snapshot, never on a shared or production machine.
"""

import argparse
import importlib.util
import inspect
import json
import sys
import traceback
import urllib.parse
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict

LOOPBACK = ("127.0.0.1", "localhost", "::1")


def load_functions(path: str) -> Dict[str, Callable]:
    """Import every .py file in `path` and collect its public functions."""
    folder = Path(path).resolve()
    if not folder.is_dir():
        raise SystemExit(f"Folder not found: {path}")
    sys.path.insert(0, str(folder))          # let sample files import each other
    functions: Dict[str, Callable] = {}
    for file in sorted(folder.glob("*.py")):
        if file.name.startswith(("_", "test_")):
            continue
        spec = importlib.util.spec_from_file_location(f"demo_app_{file.stem}", file)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        for name, func in inspect.getmembers(module, inspect.isfunction):
            if name.startswith("_") or func.__module__ != module.__name__:
                continue                      # skip private and imported functions
            key = name if name not in functions else f"{file.stem}.{name}"
            functions[key] = func
    return functions


def _convert(value: str, annotation: Any):
    if annotation is int:
        return int(value)
    if annotation is float:
        return float(value)
    if annotation is bool:
        if value.lower() in ("1", "true", "yes", "on"):
            return True
        if value.lower() in ("0", "false", "no", "off", ""):
            return False
        raise ValueError(value)
    return value


def make_handler(functions: Dict[str, Callable], show_traceback: bool = True):
    class Handler(BaseHTTPRequestHandler):
        server_version = "JANUSDemoApp/1.0"

        def log_message(self, *args):
            pass

        def _send(self, status: int, body: str, content_type="text/html; charset=utf-8"):
            data = body.encode("utf-8", errors="replace")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _handle(self, body: bytes = b""):
            parsed = urllib.parse.urlparse(self.path)
            params = {k: v[0] for k, v in urllib.parse.parse_qs(
                parsed.query, keep_blank_values=True).items()}
            params.update({k: v[0] for k, v in urllib.parse.parse_qs(
                body.decode("utf-8", "replace"), keep_blank_values=True).items()})
            name = parsed.path.lstrip("/")

            if name == "":
                items = "".join(
                    f"<li>/{escape(n)}?{escape('&'.join(inspect.signature(f).parameters))}</li>"
                    for n, f in functions.items())
                self._send(200, f"<h1>JANUS demo app</h1><ul>{items}</ul>")
                return
            func = functions.get(name)
            if func is None:
                self._send(404, "Not found")
                return

            kwargs = {}
            for pname, param in inspect.signature(func).parameters.items():
                if param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
                    continue
                if pname in params:
                    try:
                        kwargs[pname] = _convert(params[pname], param.annotation)
                    except ValueError:
                        self._send(400, f"Invalid value for parameter '{escape(pname)}'")
                        return
                elif param.default is inspect.Parameter.empty:
                    self._send(400, f"Missing parameter '{escape(pname)}'")
                    return
            try:
                result = func(**kwargs)
            except BaseException:               # an exception inside the app = a 500
                text = traceback.format_exc() if show_traceback else "Internal Server Error"
                self._send(500, text, "text/plain; charset=utf-8")
                return
            if isinstance(result, str):
                self._send(200, result)
            elif isinstance(result, bytes):
                self._send(200, result.decode("utf-8", "replace"), "text/plain; charset=utf-8")
            else:
                self._send(200, json.dumps(result, default=str), "application/json")

        def do_GET(self):
            self._handle()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            self._handle(self.rfile.read(min(length, 1_000_000)))

    return Handler


def endpoints_argument(functions: Dict[str, Callable]) -> str:
    """The --endpoints value for demo.py, e.g. '/lookup:name,/calc:expr'."""
    parts = []
    for name, func in functions.items():
        params = [p for p, v in inspect.signature(func).parameters.items()
                  if v.kind not in (v.VAR_POSITIONAL, v.VAR_KEYWORD)]
        parts.append(f"/{name}:{'|'.join(params)}" if params else f"/{name}")
    return ",".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--path", required=True, help="folder with the demo app .py files")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-traceback", action="store_true",
                        help="return a plain 500 page instead of the traceback")
    args = parser.parse_args()
    if args.host not in LOOPBACK:
        raise SystemExit("Refusing to bind to a non-loopback address: the demo app is "
                         "deliberately vulnerable. Use 127.0.0.1.")

    functions = load_functions(args.path)
    if not functions:
        raise SystemExit("No public functions found in that folder.")
    server = ThreadingHTTPServer((args.host, args.port),
                                 make_handler(functions, not args.no_traceback))
    url = f"http://{args.host}:{server.server_address[1]}"
    print(f"Serving {len(functions)} function(s) from {args.path} at {url}  (Ctrl+C to stop)")
    for name in functions:
        print(f"  {url}/{name}")
    print("\nIn a second terminal run, for example:")
    print(f'  python demo.py --app-url {url} --app-scope 127.0.0.1 '
          f'--endpoints "{endpoints_argument(functions)}" --fuzz --app-name <asset name>')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()