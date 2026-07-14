1. Using Burp Repeater, try smuggling an arbitrary prefix in the body of an HTTP/2 request using chunked encoding as follows. Remember to expand the Inspector's **Request Attributes** section and make sure the protocol is set to HTTP/2 before sending the request.

```
POST / HTTP/2 
Host: YOUR-LAB-ID.web-security-academy.net 
Transfer-Encoding: chunked 0 

SMUGGLED
```

1. Observe that every second request you send receives a 404 response, confirming that you have caused the back-end to append the subsequent request to the smuggled prefix.
    
2. In Burp Repeater, create the following request, which smuggles a complete request to the back-end server. Note that the path in both requests points to a non-existent endpoint. This means that your request will always get a 404 response. Once you have poisoned the response queue, this will make it easier to recognize any other users' responses that you have successfully captured.

```
POST /x HTTP/2 
Host: YOUR-LAB-ID.web-security-academy.net 
Transfer-Encoding: chunked 

0 

GET /x 
HTTP/1.1 Host: YOUR-LAB-ID.web-security-academy.net
```
#### Note
    Remember to terminate the smuggled request properly by including the sequence `\r\n\r\n` after the `Host` header.
    
4. Send the request to poison the response queue. You will receive the 404 response to your own request.
    
5. Wait for around 5 seconds, then send the request again to fetch an arbitrary response. Most of the time, you will receive your own 404 response. Any other response code indicates that you have successfully captured a response intended for the admin user. Repeat this process until you capture a 302 response containing the admin's new post-login session cookie.