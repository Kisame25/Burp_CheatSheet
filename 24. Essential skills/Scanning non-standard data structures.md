**Identify the vulnerability**

1. Log in to your account with the provided credentials.
2. In Burp, go to the **Proxy > HTTP history** tab.
3. Find the `GET /my-account?id=wiener` request, which contains your new authenticated session cookie.
4. Study the session cookie and notice that it contains your username in cleartext, followed by a token of some kind. These are separated by a colon, which suggests that the application may treat the cookie value as two distinct inputs.
5. Select the first part of the session cookie, the cleartext `wiener`.
6. Right-click and select **Scan selected insertion point**, then click **OK**.
7. Go to the **Dashboard** and wait for the scan to complete.

Approximately one minute after the scan starts, notice that Burp Scanner reports a **Cross-site scripting (stored)** issue. It has detected this by triggering an interaction with the Burp Collaborator server.