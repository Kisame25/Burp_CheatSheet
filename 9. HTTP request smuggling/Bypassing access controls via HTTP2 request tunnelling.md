1. Send the `GET /` request to Burp Repeater. Expand the Inspector's **Request Attributes** section and make sure the protocol is set to HTTP/2.
    
2. Using the Inspector, append an arbitrary header to the end of the request and try smuggling a `Host` header in its name as follows:    
    **Name**
```
foo: bar\r\n 
Host: abc
```

Observe that the error response indicates that the server processes your injected host, confirming that the lab is vulnerable to CRLF injection via header names.

3. In the browser, notice that the lab's search function reflects your search query in the response. Send the most recent `GET /?search=YOUR-SEARCH-QUERY` request to Burp Repeater and upgrade it to an HTTP/2 request.
    
4. In Burp Repeater, right-click on the request and select **Change request method**. Send the request and notice that the search function still works when you send the `search` parameter in the body of a `POST` request.
    
5. Add an arbitrary header and use its name field to inject a large `Content-Length` header and an additional `search` parameter as follows:
    
    **Name**
    
```
foo: bar\r\n 
Content-Length: 500\r\n
\r\n 
search=x
```


3. In the main body of the request (in the message editor panel) append arbitrary characters to the original `search` parameter until the request is longer than the smuggled `Content-Length` header.
    
4. Send the request and observe that the response now reflects the headers that were appended to your request by the front-end server:

```
0 search results for 'x: xyz 
Content-Length: 644 
cookie: session=YOUR-SESSION-COOKIE 
X-SSL-VERIFIED: 0 
X-SSL-CLIENT-CN: null 
X-FRONTEND-KEY: YOUR-UNIQUE-KEY
```

  Notice that these appear to be headers used for [client authentication](https://portswigger.net/web-security/request-smuggling/exploiting#bypassing-client-authentication).
    
5. Change the request method to `HEAD` and edit your malicious header so that it smuggles a request for the admin panel. Include the three client authentication headers, making sure to update their values as follows:
    
    **Name**

```
foo: bar\r\n 
\r\n 
GET /admin HTTP/1.1\r\n 
X-SSL-VERIFIED: 1\r\n 
X-SSL-CLIENT-CN: administrator\r\n 
X-FRONTEND-KEY: YOUR-UNIQUE-KEY\r\n 
\r\n
```

**value**
    `xyz`

6. Send the request and observe that you receive an error response saying that not enough bytes were received. This is because the `Content-Length` of the requested resource is longer than the tunnelled response you're trying to read.
    
7. Change the `:path` pseudo-header so that it points to an endpoint that returns a shorter resource. In this case, you can use `/login`.
    
8. Send the request again. You should see the start of the tunnelled HTTP/1.1 response nested in the body of your main response.
    
9. In the response, find the URL for deleting `carlos` (`/admin/delete?username=carlos`), then update the path in your tunnelled request accordingly and resend it. Although you will likely encounter an error response, `carlos` is deleted and the lab is solved.