# Local Path Traversal Training Lab

This is an intentionally vulnerable Flask application for learning with Burp Suite.
It binds only to `127.0.0.1` and uses dummy files. Do not expose it to your LAN or the internet.

## 1. Start the lab (Linux)

```bash
cd path_traversal_lab
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## 2. Configure Burp Suite

1. Start Burp Suite Community Edition.
2. Open Proxy > Proxy settings and confirm a listener on `127.0.0.1:8080`.
3. Configure your browser proxy to `127.0.0.1`, port `8080` (or use Burp's built-in browser).
4. Visit `http://127.0.0.1:5000/download?file=public.txt`.
5. In Proxy > HTTP history, find the GET request and choose Send to Repeater.

## 3. Test the intentionally vulnerable endpoint

In Repeater, edit the query parameter to this lab-only path:

```http
GET /download?file=..%2F..%2Flab-secret%2Flab-note.txt HTTP/1.1
Host: 127.0.0.1:5000
Connection: close
```

Click Send. A successful test returns the dummy `TRAINING SECRET` text with HTTP 200.
If the request returns 404, inspect the exact request path and ensure the lab folder layout
has not been changed. You can also try the decoded relative path in Repeater:

```text
../../lab-secret/lab-note.txt
```

## 4. Compare with the secure endpoint

Send the same traversal attempt to:

```http
GET /safe-download?file=..%2F..%2Flab-secret%2Flab-note.txt HTTP/1.1
Host: 127.0.0.1:5000
Connection: close
```

Expected result: HTTP 403. The secure endpoint resolves the final path and verifies that
it remains inside the `uploads` directory.

## 5. What to record

| Test | Expected result | Meaning |
|---|---:|---|
| `/download?file=public.txt` | 200 | Normal file access |
| Vulnerable endpoint + traversal | 200 | Path traversal confirmed in this lab |
| `/safe-download` + same traversal | 403 | Traversal blocked |

## 6. Stop

Press `Ctrl+C` in the terminal, then deactivate the virtual environment:

```bash
deactivate
```

## Notes

- This lab uses only local dummy files. Do not test the payload against systems you do not own
  or have explicit permission to assess.
- The vulnerable route is intentionally unsafe and must never be deployed.
- A 404 can occur if the path depth or folder layout differs; inspect the request and response
  in Repeater rather than assuming every failure means the vulnerability is absent.

## Information 
```
Student name: Tran Gia Kiet
ID student: 24110103
```