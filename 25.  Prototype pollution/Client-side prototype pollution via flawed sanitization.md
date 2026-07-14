**Find a prototype pollution source**

1. In your browser, try polluting `Object.prototype` by injecting an arbitrary property via the query string:
    
    `/?__proto__.foo=bar`
2. Open the browser DevTools panel and go to the **Console** tab.
    
3. Enter `Object.prototype`.
    
4. Study the properties of the returned object and observe that your injected `foo` property has not been added.
    
5. Try alternative prototype pollution vectors. For example:

```
/?__proto__[foo]=bar
/?constructor.prototype.foo=bar
```

6. Observe that in each instance, `Object.prototype` is not modified.
    
7. Go to the **Sources** tab and study the JavaScript files that are loaded by the target site. Notice that `deparamSanitized.js` uses the `sanitizeKey()` function defined in `searchLoggerFiltered.js` to strip potentially dangerous property keys based on a blocklist. However, it does not apply this filter recursively.
    
8. Back in the URL, try injecting one of the blocked keys in such a way that the dangerous key remains following the sanitization process. For example:

```
/?__pro__proto__to__[foo]=bar
/?__pro__proto__to__.foo=bar
/?constconstructorructor[protoprototypetype][foo]=bar
/?constconstructorructor.protoprototypetype.foo=bar
```

9. In the console, enter `Object.prototype` again. Notice that it now has its own `foo` property with the value `bar`. You've successfully found a prototype pollution source and bypassed the website's key sanitization.
    

**Identify a gadget**

1. Study the JavaScript files again and notice that `searchLogger.js` dynamically appends a script to the DOM using the `config` object's `transport_url` property if present.
    
2. Notice that no `transport_url` property is set for the `config` object. This is a potential gadget.
    

**Craft an exploit**

1. Using the prototype pollution source you identified earlier, try injecting an arbitrary `transport_url` property:
    
    `/?__pro__proto__to__[transport_url]=foo`
1. In the browser DevTools panel, go to the **Elements** tab and study the HTML content of the page. Observe that a `<script>` element has been rendered on the page, with the `src` attribute `foo`.
    
2. Modify the payload in the URL to inject an XSS proof-of-concept. For example, you can use a `data:` URL as follows:
    
    `/?__pro__proto__to__[transport_url]=data:,alert(1);`
3. Observe that the `alert(1)` is called and the lab is solved.