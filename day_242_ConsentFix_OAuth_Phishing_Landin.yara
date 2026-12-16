rule ConsentFix_OAuth_Phishing_Landing {
    meta:
        description = "Detects ConsentFix/AuthCodeFix HTML lures targeting Entra ID authorization codes."
        author = "Daniel Whitcombe"
        date = "2026-02-27"
        
    strings:
        // Commonly abused pre-consented Microsoft First-Party App IDs
        $app_azure_cli = "04b07795-8ddb-461a-bbee-02f9e1bf7b46" ascii wide nocase
        $app_ms_graph = "14d82eec-204b-4c2f-b7e8-296a70dab67e" ascii wide nocase
        
        // OAuth authorization endpoints
        $ms_login = "login.microsoftonline.com" ascii wide
        $oauth_auth = "oauth2/v2.0/authorize" ascii wide
        
        // The crucial localhost redirect parameter
        $redirect_localhost_1 = "redirect_uri=http://localhost" ascii wide nocase
        $redirect_localhost_2 = "redirect_uri=http%3A%2F%2Flocalhost" ascii wide nocase
        
        // ClickFix-style social engineering artifacts
        $lure_paste = "paste" ascii wide nocase
        $lure_url = "URL" ascii wide nocase
        $lure_copy = "copy" ascii wide nocase
        $lure_drag = "drag" ascii wide nocase
        
        // Expected code parameter in the URL instructions
        $param_code = "code=" ascii wide nocase

    condition:
        // Must target a known vulnerable app or explicitly construct the MS OAuth flow
        (1 of ($app_*) or ($ms_login and $oauth_auth))
        and
        // Must contain the localhost redirect (the core mechanism of the attack)
        1 of ($redirect_localhost_*)
        and
        // Must contain the social engineering lures instructing the user to copy/paste the code
        $param_code and 2 of ($lure_*)
}