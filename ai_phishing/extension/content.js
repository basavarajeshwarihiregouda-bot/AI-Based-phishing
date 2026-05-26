const SUSPICIOUS_KEYWORDS = ["login", "verify", "password", "otp", "bank", "urgent"];

function normalizeTabUrl(urlStr) {
    try {
        let cleaned = urlStr.trim();
        let hostname = "";
        if (cleaned.includes("://")) {
            hostname = cleaned.split("://")[1].split("/")[0].split("?")[0].split("#")[0];
        } else {
            hostname = cleaned.split("/")[0].split("?")[0].split("#")[0];
        }
        
        hostname = hostname.split(":")[0];
        let domain = hostname.toLowerCase();
        
        if (domain.startsWith("www.")) {
            domain = domain.slice(4);
        }
        
        const trustedDomains = [
            "google.com", "gmail.com", "google.co.in", "youtube.com", "microsoft.com",
            "office.com", "outlook.com", "github.com", "apple.com", "icloud.com",
            "amazon.com", "amazon.in", "linkedin.com", "facebook.com", "instagram.com",
            "whatsapp.com", "telegram.org", "reddit.com", "wikipedia.org", "stackoverflow.com",
            "netflix.com", "spotify.com", "openai.com", "chatgpt.com", "flipkart.com",
            "paytm.com", "phonepe.com", "sbi.co.in", "hdfcbank.com", "icicibank.com",
            "axisbank.com", "kotak.com", "indusind.com", "yesbank.in", "canarabank.com",
            "unionbankofindia.co.in", "irctc.co.in", "uidai.gov.in", "digilocker.gov.in",
            "cowin.gov.in", "india.gov.in", "adobe.com", "dropbox.com", "zoom.us",
            "discord.com", "oracle.com", "ibm.com", "nvidia.com", "intel.com", "samsung.com",
            "indusind.bank.in"
        ];
        
        const matchedBase = trustedDomains.find(d => domain === d || domain.endsWith("." + d));
        if (matchedBase) {
            return matchedBase;
        }
    } catch (e) {
        console.error("Error normalizing URL:", e);
    }
    return urlStr;
}

function scanPage() {
    const currentUrl = window.location.href;
    const normalizedUrl = normalizeTabUrl(currentUrl);
    const isTrusted = currentUrl !== normalizedUrl;
    
    if (isTrusted) {
        console.log("Silent scan: page belongs to trusted domain", normalizedUrl);
        return;
    }

    const text = document.body.innerText.toLowerCase();
    
    const foundKeywords = SUSPICIOUS_KEYWORDS.filter(word => {
        // Use regex to find exact word matches
        const regex = new RegExp(`\\b${word}\\b`, "i");
        return regex.test(text);
    });
    
    if (foundKeywords.length > 0) {
        // Optionally notify background script
        try {
            chrome.runtime.sendMessage({ 
                type: "SUSPICIOUS_CONTENT_DETECTED", 
                keywords: foundKeywords 
            });
        } catch(e) {}
    }
}

// Run scanner after page loads
if (document.readyState === "complete" || document.readyState === "interactive") {
    setTimeout(scanPage, 1500); // Give it a slight delay so dynamic content can load
} else {
    document.addEventListener("DOMContentLoaded", () => {
        setTimeout(scanPage, 1500);
    });
}
