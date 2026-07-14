1. Send the `POST /register` request to Burp Repeater.
    
2. In Burp Repeater, experiment with the registration request. Observe that if you attempt to register the same username more than once, you get a different response.
    
3. In a separate Repeater tab, use what you've learned from the JavaScript import to construct a confirmation request with an arbitrary token. For example:

```
POST /confirm?token=1 HTTP/2
Host: YOUR-LAB-ID.web-security-academy.net
Cookie: phpsessionid=YOUR-SESSION-ID
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

4. Add both requests to a new tab group.
    
5. Try sending both requests sequentially and in parallel several times, making sure to change the username in the registration request each time to avoid hitting the separate `Account already exists with this name` code path. For details on how to do this, see [Sending grouped HTTP requests](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group).
    
6. Notice that the confirmation response consistently arrives much quicker than the response to the registration request.