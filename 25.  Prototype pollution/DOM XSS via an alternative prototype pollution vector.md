**Find a prototype pollution source**

1. In your browser, try polluting `Object.prototype` by injecting an arbitrary property via the query string:
    
    `/?__proto__[foo]=bar`
2. Open the browser DevTools panel and go to the **Console** tab.
    
3. Enter `Object.prototype`.
    
4. Study the properties of the returned object and observe that your injected `foo` property has not been added.
    
5. Back in the query string, try using an alternative prototype pollution vector:
    
    `/?__proto__.foo=bar`
6. In the console, enter `Object.prototype` again. Notice that it now has its own `foo` property with the value `bar`. You've successfully found a prototype pollution source.
    

**Identify a gadget**

7. In the browser DevTools panel, go to the **Sources** tab.
    
8. Study the JavaScript files that are loaded by the target site and look for any DOM XSS sinks.
    
9. Notice that there is an `eval()` sink in `searchLoggerAlternative.js`.
    
10. Notice that the `manager.sequence` property is passed to `eval()`, but this isn't defined by default.
    

**Craft an exploit**

11. Using the prototype pollution source you identified earlier, try injecting an arbitrary `sequence` property containing an XSS proof-of-concept payload:
    
    `/?__proto__.sequence=alert(1)`
12. Observe that the payload doesn't execute.
    
13. In the browser DevTools panel, go to the **Console** tab. Observe that you have triggered an error.
    
14. Click the link at the top of the stack trace to jump to the line where `eval()` is called.
    
15. Click the line number to add a breakpoint to this line, then refresh the page.
    
16. Hover the mouse over the `manager.sequence` reference and observe that its value is `alert(1)1`. This indicates that we have successfully passed our payload into the sink, but a numeric `1` character is being appended to it, resulting in invalid JavaScript syntax.
    
17. Click the line number again to remove the breakpoint, then click the play icon at the top of the browser window to resume code execution.
    
18. Add trailing minus character to the payload to fix up the final JavaScript syntax:
    
    `/?__proto__.sequence=alert(1)-`
19. Observe that the `alert(1)` is called and the lab is solved.