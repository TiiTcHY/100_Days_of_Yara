rule ConsentFix_Initial_Cloudflare_Lure {
    meta:
        description = "Detects fake Cloudflare verification pages used in ConsentFix."
        author = "Daniel Whitcombe"
        date = "2026-02-27"

    strings:
        // *** Fake Cloudflare Visual Indicators ***
        $cf1 = "<title>Just a moment...</title>" nocase ascii wide
        $cf2 = "Ray ID:" ascii wide
        $cf3 = "Verify you are human" nocase ascii wide
        $cf4 = "cloudflare" nocase ascii wide
        
        // *** ConsentFix Specific: Email Input ***
        $email_input = "type=\"email\"" ascii wide
        $email_prompt = "work or school account" nocase ascii wide
        
        // *** JavaScript Filtering Logic (Blocking Personal Accounts) ***
        $block_1 = "gmail.com" ascii wide
        $block_2 = "yahoo.com" ascii wide
        $block_3 = "hotmail.com" ascii wide
        $block_4 = "outlook.com" ascii wide

        // *** The Redirect Target (Microsoft OAuth) ***
        // Sometimes staged in the HTML for the next step of the attack
        $oauth_url = "login.microsoftonline.com/common/oauth2/v2.0/authorize" ascii wide

    condition:
        // It must masquerade as Cloudflare
        2 of ($cf*) and 
        // It must have an email input field
        $email_input and 
        // It must either check for personal domains, ask for a business email, or contain the OAuth link
        (2 of ($block_*) or $email_prompt or $oauth_url)
}