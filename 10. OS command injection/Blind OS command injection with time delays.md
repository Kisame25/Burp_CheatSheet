1. Use Burp Suite to intercept and modify the request that submits feedback.
2. Modify the `email` parameter, changing it to:
    
    `email=x||ping+-c+10+127.0.0.1||`
3. Observe that the response takes 10 seconds to return.