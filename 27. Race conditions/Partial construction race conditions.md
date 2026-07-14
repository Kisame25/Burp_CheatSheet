### Predict a potential collision

1. Study the user registration mechanism. Observe that:
    
    - You can only register using `@ginandjuice.shop` email addresses.
    - To complete the registration, you need to visit the confirmation link, which is sent via email.
    - As you don't have access to an `@ginandjuice.shop` email account, you don't appear to have a way to access a valid confirmation link.
2. In Burp, from the proxy history, notice that there is a request to fetch `/resources/static/users.js`.
    
3. Study the JavaScript and notice that this dynamically generates a form for the confirmation page, which is presumably linked from the confirmation email. This leaks the fact that the final confirmation is submitted via a `POST` request to `/confirm`, with the token provided in the query string.
    
4. In Burp Repeater, create an equivalent request to what your browser might send when clicking the confirmation link. For example:

```
POST /confirm?token=1 HTTP/2
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: x-www-form-urlencoded
Content-Length: 0
```

5. Experiment with the `token` parameter in your newly crafted confirmation request. Observe that:
    
    - If you submit an arbitrary token, you receive an `Incorrect token: <YOUR-TOKEN>` response.
    - If you remove the parameter altogether, you receive a `Missing parameter: token` response.
    - If you submit an empty token parameter, you receive a `Forbidden` response.
6. Consider that this `Forbidden` response may indicate that the developers have patched a vulnerability that could be exploited by sending an empty token parameter.
    
7. Consider that there may be a small race window between:
    
    1. When you submit a request to register a user.
    2. When the newly generated registration token is actually stored in the database.
    
    If so, there may be a temporary sub-state in which `null` (or equivalent) is a valid token for confirming the user's registration.
    
8. Experiment with different ways of submitting a token parameter with a value equivalent to `null`. For example, some frameworks let you to pass an empty array as follows:
    
    `POST /confirm?token[]=`
9. Observe that this time, instead of the `Forbidden` response, you receive an `Invalid token: Array` response. This shows that you've successfully passed in an empty array, which could potentially match an uninitialized registration token.