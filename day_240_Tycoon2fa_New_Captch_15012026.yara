rule Tycoon2FA_Glow_Redirector
{
    meta:
        description = "Tycoon2FA Glow Redirector Captcha Pages"
        author = "Daniel Whitcombe"
        date = "15/01/2026"        
        url = "hxxps[:]//sheets.poumicha[.]company/D3Jaz@NId2DRggGSRRH0Qmd/"
    strings:
        $lure1 = "Human check required"
        $lure2 = "Click to verify"
        $lure3 = "Bot activity detected. Reloading...."
        $lure4 = "Verified"

        $js1 = "Date.now() - startTime" ascii
        $js2 = "delay <" ascii
        $js3 = "location.reload" ascii

    condition:
        2 of ($lure*) and 3 of ($js*)
}