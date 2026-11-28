"""Static, invented pages for the decoy.

No submitted value is reflected back to the visitor, and every dynamic value is
HTML-escaped.  The files are harmless fiction and contain no real data.
"""

from __future__ import annotations

from html import escape

FILES: dict[str, tuple[str, str]] = {
    "quarterly-notes.txt": (
        "Quarterly notes",
        "This is a decoy file. It contains invented text and no real data.\n",
    ),
    "backup-plan.txt": (
        "Backup plan",
        "This is a decoy file. The schedule and names here are fictional.\n",
    ),
    "onboarding.txt": (
        "Onboarding",
        "This is a decoy file. It is safe to open and contains no secrets.\n",
    ),
}

_STYLE = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f4f1ea;
color:#202020;margin:0;padding:3rem 1rem}
main{max-width:34rem;margin:0 auto;background:#fff;border:1px solid #ddd6c8;
border-radius:10px;padding:2rem;box-shadow:0 8px 24px rgba(0,0,0,.06)}
h1{font-size:1.4rem;margin-top:0}
label{display:block;margin:.9rem 0 .3rem;font-weight:600}
input{width:100%;box-sizing:border-box;padding:.6rem;border:1px solid #bbb;
border-radius:6px;font-size:1rem}
button{margin-top:1.2rem;padding:.65rem 1rem;border:0;border-radius:6px;
background:#7a3b2e;color:#fff;font-size:1rem;cursor:pointer}
.error{background:#fdecea;color:#8a1c1c;padding:.6rem;border-radius:6px}
ul{padding-left:1.2rem}
a{color:#7a3b2e}
.note{color:#666;font-size:.9rem}
"""


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )


def login_page(*, error: bool = False) -> str:
    error_block = '<p class="error">Invalid username or password.</p>' if error else ""
    body = (
        "<h1>Sign in</h1>"
        f"{error_block}"
        '<form method="post" action="/login" autocomplete="off">'
        '<label for="username">Username</label>'
        '<input id="username" name="username" type="text" maxlength="256" required>'
        '<label for="password">Password</label>'
        '<input id="password" name="password" type="password" maxlength="256" required>'
        '<button type="submit">Sign in</button>'
        "</form>"
        '<p class="note">Authorized use only.</p>'
    )
    return _page("Sign in", body)


def admin_page() -> str:
    links = "".join(
        f'<li><a href="/admin/files/{escape(name)}">{escape(title)}</a></li>'
        for name, (title, _) in FILES.items()
    )
    body = (
        "<h1>Administration</h1>"
        '<p class="note">This is a decoy area. The files are invented.</p>'
        f"<ul>{links}</ul>"
        '<p><a href="/">Sign out</a></p>'
    )
    return _page("Administration", body)


def file_page(name: str) -> str:
    title, content = FILES[name]
    body = f'<h1>{escape(title)}</h1><pre>{escape(content)}</pre><p><a href="/admin">Back</a></p>'
    return _page(title, body)
