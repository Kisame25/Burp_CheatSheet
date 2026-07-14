**Find a prototype pollution source**

1. In your browser, try polluting `Object.prototype` by injecting an arbitrary property via the query string:
    
    `/?__proto__[foo]=bar`
2. Open the browser DevTools panel and go to the **Console** tab.
    
3. Enter `Object.prototype`.
    
4. Study the properties of the returned object and observe that your injected `foo` property has been added. You've successfully found a prototype pollution source.
    

**Identify a gadget**

1. In the browser DevTools panel, go to the **Sources** tab.
    
2. Study the JavaScript files that are loaded by the target site and look for any DOM XSS sinks.
    
3. In `searchLoggerConfigurable.js`, notice that if the `config` object has a `transport_url` property, this is used to dynamically append a script to the DOM.
    
4. Observe that a `transport_url` property is defined for the `config` object, so this doesn't appear to be vulnerable.
    
5. Observe that the next line uses the `Object.defineProperty()` method to make the `transport_url` unwritable and unconfigurable. However, notice that it doesn't define a `value` property.
    

**Craft an exploit**

6. Using the prototype pollution source you identified earlier, try injecting an arbitrary value property:
    
    `/?__proto__[value]=foo`
7. In the browser DevTools panel, go to the **Elements** tab and study the HTML content of the page. Observe that a `<script>` element has been rendered on the page, with the `src` attribute `foo`.
    
8. Modify the payload in the URL to inject an XSS proof-of-concept. For example, you can use a `data:` URL as follows:
    
    `/?__proto__[value]=data:,alert(1);`
9. Observe that the `alert(1)` is called and the lab is solved.