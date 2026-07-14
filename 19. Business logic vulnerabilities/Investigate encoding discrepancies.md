1. Try to register an account with the following email:
    
    `=?iso-8859-1?q?=61=62=63?=foo@ginandjuice.shop`.
    
    This is the email `abcfoo@ginandjuice.shop`, with the abc portion encoded using Q encoding, which is part of the "encoded-word" standard.
    
2. Notice that the registration is blocked with the error: "Registration blocked for security reasons."
    
3. Try to register an account with the following UTF-8 encoded email:
    
    `=?utf-8?q?=61=62=63?=foo@ginandjuice.shop`.
    
4. Notice that the registration is blocked with the same error message. This suggests that the server is detecting and rejecting attempts to manipulate the registration email with encoded word encoding. It is possible that less common encoding formats may not be picked up by the server's validation.
    
5. Try to register an account with the following UTF-7 encoded email:
    
    `=?utf-7?q?&AGEAYgBj-?=foo@ginandjuice.shop`.
    
6. Notice that this attempt doesn't trigger an error. This suggests that the server doesn't recognize UTF-7 encoding as a security threat. Because UTF-7 encoding appears to bypass the server's validation, you may be able to use it to craft an attack that tricks the server into sending a confirmation email to your exploit server email address while appearing to still satisfy the `ginandjuice.shop` domain requirement.