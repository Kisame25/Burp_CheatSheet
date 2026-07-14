### Predict a potential collision

1. Experiment with the login function by intentionally submitting incorrect passwords for your own account.
    
2. Observe that if you enter the incorrect password more than three times, you're temporarily blocked from making any more login attempts for the same account.
    
3. Try logging in using another arbitrary username and observe that you see the normal `Invalid username or password` message. This indicates that the rate limit is enforced per-username rather than per-session.
    
4. Deduce that the number of failed attempts per username must be stored server-side.
    
5. Consider that there may be a race window between:
    
    - When you submit the login attempt.
    - When the website increments the counter for the number of failed login attempts associated with a particular username.

### Benchmark the behavior

1. From the proxy history, find a `POST /login` request containing an unsuccessful login attempt for your own account.
    
2. Send this request to Burp Repeater.
    
3. In Repeater, add the new tab to a group. For details on how to do this, see [Creating a new tab group](https://portswigger.net/burp/documentation/desktop/tools/repeater/groups#creating-a-new-tab-group).
    
4. Right-click the grouped tab, then select **Duplicate tab**. Create 19 duplicate tabs. The new tabs are automatically added to the group.
5. Send the group of requests in sequence, using separate connections to reduce the chance of interference. For details on how to do this, see [Sending requests in sequence](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group#sending-requests-in-sequence).
    
6. Observe that after two more failed login attempts, you're temporarily locked out as expected.
    

### Probe for clues

1. Send the group of requests again, but this time in parallel. For details on how to do this, see [Sending requests in parallel](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group#sending-requests-in-parallel)
    
2. Study the responses. Notice that although you have triggered the account lock, more than three requests received the normal `Invalid username and password` response.
    
3. Infer that if you're quick enough, you're able to submit more than three login attempts before the account lock is triggered.
    

### Prove the concept

1. Still in Repeater, highlight the value of the `password` parameter in the `POST /login` request.
    
2. Right-click and select **Extensions > Turbo Intruder > Send to turbo intruder**.
    
3. In Turbo Intruder, in the request editor, notice that the value of the `password` parameter is automatically marked as a payload position with the `%s` placeholder.
    
4. Change the `username` parameter to `carlos`.
    
5. From the drop-down menu, select the `examples/race-single-packet-attack.py` template.
    
6. In the Python editor, edit the template so that your attack queues the request once using each of the candidate passwords. For simplicity, you can copy the following example


```
def queueRequests(target, wordlists):

    # as the target supports HTTP/2, use engine=Engine.BURP2 and concurrentConnections=1 for a single-packet attack
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2
                           )
    
    # assign the list of candidate passwords from your clipboard
    passwords = wordlists.clipboard
    
    # queue a login request using each password from the wordlist
    # the 'gate' argument withholds the final part of each request until engine.openGate() is invoked
    for password in passwords:
        engine.queue(target.req, password, gate='1')
    
    # once every request has been queued
    # invoke engine.openGate() to send all requests in the given gate simultaneously
    engine.openGate('1')


def handleResponse(req, interesting):
    table.add(req)
```

7. Note that we're assigning the password list from the clipboard by referencing `wordlists.clipboard`. Copy the list of candidate passwords to your clipboard.
    
8. Launch the attack.
    
9. Study the responses.
    
    - If you have no successful logins, wait for the account lock to reset and then repeat the attack. You might want to remove any passwords from the list that you know are incorrect.
    - If you get a 302 response, notice that this login appears to be successful. Make a note of the corresponding password from the **Payload** column.
10. Wait for the account lock to reset, then log in as `carlos` using the identified password.
    
11. Access the admin panel and delete the user `carlos` to solve the lab.