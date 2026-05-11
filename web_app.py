"""Browser-based SecureChat interface using only Python standard library."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from SecureChat.algorithms import elgamal, rc4
from SecureChat.ca.certificate import CertificateAuthority
from SecureChat.core import key_manager, messenger, storage
from SecureChat.network.server import SecureChatServer

WEB_HOST = "127.0.0.1"
WEB_PORT = 8080
WEB_KEY_BITS = 192
HTML_ENCODING = "utf-8"


class WebSecureChatState:
    """In-memory state for the two-browser SecureChat demo."""

    def __init__(self):
        """Create CA, relay server, users, and messenger.

        Parameters:
            None.
        Returns:
            None.
        Cryptographic step:
            Initializes CA certificates, ElGamal identities, and storage keys.
        """
        self.ca = CertificateAuthority(WEB_KEY_BITS)
        self.server = SecureChatServer()
        self.messenger = messenger.Messenger(self.server, self.ca)
        self.users = {
            "alice": messenger.create_user("alice", self.ca, self.server, WEB_KEY_BITS),
            "bob": messenger.create_user("bob", self.ca, self.server, WEB_KEY_BITS),
        }
        self.visible_history = {"alice": [], "bob": []}

    def send(self, sender_id: str, receiver_id: str, text: str) -> dict:
        """Encrypt and route a message between web users.

        Parameters:
            sender_id (str): Sender user id.
            receiver_id (str): Receiver user id.
            text (str): Plaintext message.
        Returns:
            dict: Display details including ciphertext and encrypted key.
        Cryptographic step:
            Runs certificate verification, ElGamal session-key encryption, RC4
            message encryption, server routing, and Blowfish sent-message storage.
        """
        sender = self.users[sender_id]
        receiver_key = self.server.get_public_key(receiver_id)
        receiver_cert = self.server.get_certificate(receiver_id)
        if not self.ca.verify_certificate(receiver_cert):
            raise ValueError("receiver certificate is invalid")
        session_key = sender.keys.next_session_key()
        encrypted_k = elgamal.encrypt_session_key(session_key, receiver_key)
        rc4_key = key_manager.int_to_key_bytes(session_key)
        rc4_ciphertext = rc4.encrypt(text, rc4_key)
        package = {
            "encrypted_K": encrypted_k,
            "rc4_ciphertext": rc4_ciphertext,
            "sender_cert": sender.certificate,
        }
        self.server.route_message(sender_id, receiver_id, package)
        storage_ciphertext = storage.save_message(sender_id, f"To {receiver_id}: {text}", sender.storage_key)
        entry = {
            "direction": "sent",
            "peer": receiver_id,
            "plaintext": text,
            "session_key": str(session_key),
            "encrypted_key": {"c1": str(encrypted_k[0]), "c2": str(encrypted_k[1])},
            "rc4_ciphertext_hex": rc4_ciphertext.hex(" "),
            "storage_ciphertext_hex": storage_ciphertext.hex(" "),
        }
        self.visible_history[sender_id].append(entry)
        return entry

    def receive_for(self, user_id: str) -> list:
        """Fetch, decrypt, and store all queued messages for a user.

        Parameters:
            user_id (str): Recipient user id.
        Returns:
            list: Newly decrypted display entries.
        Cryptographic step:
            Verifies sender certificate, decrypts session key with ElGamal,
            decrypts RC4 ciphertext, and stores plaintext with Blowfish.
        """
        user = self.users[user_id]
        new_entries = []
        for package in self.server.fetch_inbox(user_id):
            sender_id = package["sender_cert"]["user_id"]
            if not self.ca.verify_certificate(package["sender_cert"]):
                raise ValueError("sender certificate is invalid")
            session_key = elgamal.decrypt_session_key(package["encrypted_K"], user.private_key)
            plaintext = rc4.decrypt(package["rc4_ciphertext"], key_manager.int_to_key_bytes(session_key))
            storage_ciphertext = storage.save_message(user_id, f"From {sender_id}: {plaintext}", user.storage_key)
            entry = {
                "direction": "received",
                "peer": sender_id,
                "plaintext": plaintext,
                "session_key": str(session_key),
                "encrypted_key": {
                    "c1": str(package["encrypted_K"][0]),
                    "c2": str(package["encrypted_K"][1]),
                },
                "rc4_ciphertext_hex": package["rc4_ciphertext"].hex(" "),
                "storage_ciphertext_hex": storage_ciphertext.hex(" "),
            }
            self.visible_history[user_id].append(entry)
            new_entries.append(entry)
        return new_entries

    def history_for(self, user_id: str) -> list:
        """Return visible web history for a user.

        Parameters:
            user_id (str): User id.
        Returns:
            list: Sent and received message entries.
        Cryptographic step:
            Displays already encrypted/decrypted message-flow metadata.
        """
        return self.visible_history[user_id]


STATE = None


def get_state() -> WebSecureChatState:
    """Return the lazy web application state.

    Parameters:
        None.
    Returns:
        WebSecureChatState: Initialized web demo state.
    Cryptographic step:
        Lazily generates CA, ElGamal keys, certificates, and storage keys.
    """
    global STATE
    if STATE is None:
        STATE = WebSecureChatState()
    return STATE


def _page(user_id: str = "alice") -> str:
    """Render the SecureChat browser page.

    Parameters:
        user_id (str): Active user id.
    Returns:
        str: HTML document.
    Cryptographic step:
        User interface for cryptographic send/receive operations.
    """
    other = "bob" if user_id == "alice" else "alice"
    state = get_state()
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SecureChat - {user_id.title()}</title>
  <style>
    :root {{
      color-scheme: light;
      --ink: #17202a;
      --muted: #667085;
      --line: #d0d5dd;
      --panel: #ffffff;
      --bg: #f3f6f8;
      --accent: #0f766e;
      --accent-dark: #115e59;
      --warn: #7c2d12;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: Arial, Helvetica, sans-serif;
      background: var(--bg);
      color: var(--ink);
    }}
    header {{
      background: #0b1f26;
      color: white;
      padding: 18px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}
    header h1 {{ margin: 0; font-size: 22px; }}
    header nav a {{
      color: white;
      text-decoration: none;
      border: 1px solid rgba(255,255,255,.35);
      padding: 8px 10px;
      border-radius: 6px;
      margin-left: 8px;
    }}
    main {{
      max-width: 1120px;
      margin: 0 auto;
      padding: 22px;
      display: grid;
      grid-template-columns: minmax(280px, 360px) 1fr;
      gap: 18px;
    }}
    section {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 16px;
    }}
    h2 {{ margin: 0 0 12px; font-size: 18px; }}
    label {{ display: block; color: var(--muted); font-size: 13px; margin: 12px 0 6px; }}
    select, textarea {{
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px;
      font: inherit;
      background: white;
    }}
    textarea {{ min-height: 140px; resize: vertical; }}
    button {{
      margin-top: 12px;
      width: 100%;
      border: 0;
      border-radius: 6px;
      padding: 11px 12px;
      background: var(--accent);
      color: white;
      font-weight: 700;
      cursor: pointer;
    }}
    button:hover {{ background: var(--accent-dark); }}
    .secondary {{ background: #344054; }}
    .secondary:hover {{ background: #1d2939; }}
    .status {{
      min-height: 22px;
      margin-top: 10px;
      color: var(--muted);
      font-size: 13px;
    }}
    .status.error {{ color: #b42318; }}
    .status.ok {{ color: var(--accent-dark); }}
    .identity {{
      font-family: Consolas, monospace;
      overflow-wrap: anywhere;
      font-size: 12px;
      background: #f8fafc;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px;
    }}
    .message {{
      border: 1px solid var(--line);
      border-left: 4px solid var(--accent);
      border-radius: 7px;
      padding: 12px;
      margin-bottom: 12px;
      background: #fff;
    }}
    .message.received {{ border-left-color: #2563eb; }}
    .meta {{ color: var(--muted); font-size: 12px; margin-bottom: 8px; }}
    .plain {{ font-size: 16px; margin-bottom: 10px; }}
    details {{
      border-top: 1px solid var(--line);
      padding-top: 8px;
      color: var(--warn);
      font-size: 12px;
    }}
    code {{
      display: block;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      color: #344054;
      margin-top: 6px;
    }}
    @media (max-width: 780px) {{
      main {{ grid-template-columns: 1fr; padding: 14px; }}
      header {{ align-items: flex-start; flex-direction: column; }}
      header nav a {{ display: inline-block; margin: 4px 6px 0 0; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>SecureChat: {user_id.title()}</h1>
    <nav>
      <a href="/chat?user=alice" target="_blank">Open Alice</a>
      <a href="/chat?user=bob" target="_blank">Open Bob</a>
    </nav>
  </header>
  <main>
    <section>
      <h2>Send Message</h2>
      <label>From</label>
      <div class="identity">{user_id}</div>
      <label>To</label>
      <select id="receiver">
        <option value="{other}">{other}</option>
      </select>
      <label>Message</label>
      <textarea id="message" placeholder="Type a secret message"></textarea>
      <button id="send">Encrypt and Send</button>
      <button id="refresh" class="secondary">Refresh Inbox</button>
      <div id="status" class="status">Ready.</div>
      <h2 style="margin-top:20px">Public Key</h2>
      <div class="identity">{state.users[user_id].public_key}</div>
    </section>
    <section>
      <h2>Conversation</h2>
      <div id="messages"></div>
    </section>
  </main>
  <script>
    const user = "{user_id}";
    const statusBox = document.getElementById("status");
    function setStatus(text, kind = "") {{
      statusBox.textContent = text;
      statusBox.className = `status ${{kind}}`;
    }}
    function escapeHtml(value) {{
      return String(value).replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch]));
    }}
    function render(entries) {{
      const box = document.getElementById("messages");
      box.innerHTML = entries.map(item => `
        <div class="message ${{item.direction}}">
          <div class="meta">${{item.direction.toUpperCase()}} ${{item.direction === "sent" ? "to" : "from"}} ${{escapeHtml(item.peer)}}</div>
          <div class="plain">${{escapeHtml(item.plaintext)}}</div>
          <details>
            <summary>cryptography details</summary>
            <code>ElGamal encrypted session key:
c1=${{item.encrypted_key.c1}}
c2=${{item.encrypted_key.c2}}

RC4 ciphertext:
${{item.rc4_ciphertext_hex}}

Blowfish storage ciphertext:
${{item.storage_ciphertext_hex}}</code>
          </details>
        </div>
      `).join("");
    }}
    async function refresh() {{
      try {{
        const response = await fetch(`/api/inbox?user=${{user}}`, {{ cache: "no-store" }});
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Refresh failed");
        render(data.history);
        setStatus(`Inbox refreshed. ${{data.history.length}} message(s) visible.`, "ok");
      }} catch (error) {{
        setStatus(error.message, "error");
      }}
    }}
    document.getElementById("send").addEventListener("click", async () => {{
      const message = document.getElementById("message").value.trim();
      if (!message) {{
        setStatus("Type a message first.", "error");
        return;
      }}
      try {{
        setStatus("Encrypting with ElGamal + RC4...");
        const response = await fetch("/api/send", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ sender: user, receiver: document.getElementById("receiver").value, message }})
        }});
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Send failed");
        document.getElementById("message").value = "";
        setStatus("Message encrypted, sent, and stored with Blowfish.", "ok");
        await refresh();
      }} catch (error) {{
        setStatus(error.message, "error");
      }}
    }});
    document.getElementById("refresh").addEventListener("click", refresh);
    refresh();
    setInterval(refresh, 1200);
  </script>
</body>
</html>"""


class SecureChatWebHandler(BaseHTTPRequestHandler):
    """HTTP handler for the SecureChat web interface."""

    def _send_json(self, value: dict, status: int = 200) -> None:
        """Send a JSON response.

        Parameters:
            value (dict): Response object.
            status (int): HTTP status code.
        Returns:
            None.
        Cryptographic step:
            Serializes cryptographic operation results for the browser UI.
        """
        data = json.dumps(value).encode(HTML_ENCODING)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, value: str, status: int = 200) -> None:
        """Send an HTML response.

        Parameters:
            value (str): HTML document.
            status (int): HTTP status code.
        Returns:
            None.
        Cryptographic step:
            Presents encrypted messaging controls to the user.
        """
        data = value.encode(HTML_ENCODING)
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        """Handle browser GET requests.

        Parameters:
            None.
        Returns:
            None.
        Cryptographic step:
            Serves chat pages and retrieves decrypted inbox entries.
        """
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/chat"):
            query = parse_qs(parsed.query)
            user = query.get("user", ["alice"])[0].lower()
            state = get_state()
            if user not in state.users:
                self._send_html("Unknown user", 404)
                return
            self._send_html(_page(user))
            return
        if parsed.path == "/api/inbox":
            user = parse_qs(parsed.query).get("user", ["alice"])[0].lower()
            state = get_state()
            if user not in state.users:
                self._send_json({"error": "unknown user"}, 404)
                return
            state.receive_for(user)
            self._send_json({"history": state.history_for(user)})
            return
        if parsed.path == "/api/users":
            self._send_json({"users": list(get_state().users.keys())})
            return
        self._send_html("Not found", 404)

    def do_POST(self):
        """Handle browser POST requests.

        Parameters:
            None.
        Returns:
            None.
        Cryptographic step:
            Accepts plaintext from one local UI, encrypts it, and routes it.
        """
        if self.path != "/api/send":
            self._send_json({"error": "not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode(HTML_ENCODING))
            sender = payload["sender"].lower()
            receiver = payload["receiver"].lower()
            message = payload["message"]
            state = get_state()
            if sender not in state.users or receiver not in state.users:
                self._send_json({"error": "unknown sender or receiver"}, 400)
                return
            result = state.send(sender, receiver, message)
            self._send_json({"sent": result})
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def log_message(self, format, *args):
        """Silence default request logging.

        Parameters:
            format (str): Log format.
            *args: Log arguments.
        Returns:
            None.
        Cryptographic step:
            Keeps terminal output focused on web app URLs.
        """
        return


def start_web_app(host: str = WEB_HOST, port: int = WEB_PORT):
    """Start the SecureChat web application.

    Parameters:
        host (str): Bind host.
        port (int): Bind port.
    Returns:
        None.
    Cryptographic step:
        Runs the local browser interface for encrypted messaging.
    """
    print("SecureChat web app is ready.")
    print(f"Alice: http://{host}:{port}/chat?user=alice")
    print(f"Bob:   http://{host}:{port}/chat?user=bob")
    print("Open both links in two browser tabs or windows.")
    with ThreadingHTTPServer((host, port), SecureChatWebHandler) as httpd:
        httpd.serve_forever()
