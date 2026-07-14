1. Send a request for `GET /` to Burp Repeater. Expand the Inspector's **Request Attributes** section and make sure the protocol is set to HTTP/2.
    
2. Change the path of the request to a non-existent endpoint, such as `/x`. This means that your request will always get a 404 response. Once you have poisoned the response queue, this will make it easier to recognize any other users' responses that you have successfully captured.
    
3. Using the Inspector, append an arbitrary header to the end of the request. In the header value, inject `\r\n` sequences to split the request so that you're smuggling another request to a non-existent endpoint as follows:
    
    **Name**
    `foo`
    **Value**
```
bar\r\n \r\n 
GET /x HTTP/1.1\r\n 
Host: YOUR-LAB-ID.web-security-academy.net
```

4. Send the request. When the front-end server appends `\r\n\r\n` to the end of the headers during downgrading, this effectively converts the smuggled prefix into a complete request, poisoning the response queue.
    
5. Wait for around 5 seconds, then send the request again to fetch an arbitrary response. Most of the time, you will receive your own 404 response. Any other response code indicates that you have successfully captured a response intended for the admin user. Repeat this process until you capture a 302 response containing the admin's new post-login session cookie.
    
    #### Note
    
    If you receive some 200 responses but can't capture a 302 response even after a lot of attempts, send 10 ordinary requests to reset the connection and try again.
    
6. Copy the session cookie and use it to send the following request:

```
GET /admin HTTP/2 
Host: YOUR-LAB-ID.web-security-academy.net 
Cookie: session=STOLEN-SESSION-COOKIE
```

7. Send the request repeatedly until you receive a 200 response containing the admin panel.
    
8. In the response, find the URL for deleting `carlos` (`/admin/delete?username=carlos`), then update the path in your request accordingly. Send the request to delete `carlos` to solve the lab.