rule ConsentFix_OAuth_Phishing {
    meta:
        description = "Detects ConsentFix/AuthCodeFix phishing pages that abuse Azure CLI OAuth flow"
        author = "Daniel Whitcombe"
        date = "2026-02-27"

    strings:
        // *** Core Indicator: Target Application ***
        // Azure CLI App ID (Commonly abused because it allows localhost redirects and is trusted)
        $appid_azure_cli = "04b07795-8ddb-461a-bbee-02f9e1bf7b46" ascii wide

        // *** The "Trick" Instructions ***
        // Instructions telling the user to copy the URL from the address bar or the error page
        $instr_1 = "copy the url" ascii wide nocase
        $instr_2 = "paste the url" ascii wide nocase
        $instr_3 = "address bar" ascii wide nocase
        $instr_4 = "verification code" ascii wide nocase
        $instr_5 = "localhost" ascii wide // The user is often told to look for this

        // *** Technical Indicators in the Phishing Script ***
        // Code looking for the OAuth response parameters in the pasted text
        $code_param = "code=" ascii wide
        $state_param = "state=" ascii wide
        $error_check = "connection_error" ascii wide // Often mocks a connection error

        // *** HTML Elements ***
        // The specific input field where they want the URL pasted
        $input_field = "type=\"text\"" ascii wide
        $submit_btn = "verify" ascii wide nocase

    condition:
        // Must contain the Azure CLI App ID (strongest signal) AND suspicious instructions
        $appid_azure_cli and 
        (
            2 of ($instr_*) or 
            (1 of ($instr_*) and $code_param)
        )
}