2. Load the lab in Burp's built-in browser.
    
3. [Enable DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/enabling) and [enable the prototype pollution option](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/prototype-pollution#enabling-prototype-pollution).
    
4. Open the browser DevTools panel, go to the **DOM Invader** tab, then reload the page.
    
5. Observe that DOM Invader has identified two prototype pollution vectors in the `hash` property i.e. the URL fragment string.
    
6. Click **Scan for gadgets**. A new tab opens in which DOM Invader begins scanning for gadgets using the selected source.
    
7. When the scan is complete, open the DevTools panel in the same tab as the scan, then go to the **DOM Invader** tab.
    
8. Observe that DOM Invader has successfully accessed the `setTimeout()` sink via the `hitCallback` gadget.
    
9. Click **Exploit**. DOM Invader automatically generates a proof-of-concept exploit and calls `alert(1)`.
    
10. Disable DOM Invader.
    
11. In the browser, go to the lab's exploit server.
    
12. In the **Body** section, craft an exploit that will navigate the victim to a malicious URL as follows:

```
<script>
    location="https://YOUR-LAB-ID.web-security-academy.net/#__proto__[hitCallback]=alert%28document.cookie%29"
</script>
```

13. Test the exploit on yourself, making sure that you're navigated to the lab's home page and that the `alert(document.cookie)` payload is triggered.
    
14. Go back to the exploit server and deliver the exploit to the victim to solve the lab.