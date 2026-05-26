// PhishGuard Extension Background Service Worker

let BACKEND_API = "http://127.0.0.1:5000/predict";

async function checkBackend() {
    try {
        const res = await fetch("http://127.0.0.1:5000/", { method: "GET" });
        if (res.ok) {
            BACKEND_API = "http://127.0.0.1:5000/predict";
            return;
        }
    } catch(e) {}
    BACKEND_API = "https://phishing-detection-project-1-ysuh.onrender.com/predict";
}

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

chrome.runtime.onInstalled.addListener(() => {
  console.log("PhishGuard Extension installed.");
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.url || (changeInfo.status === "complete" && tab.url)) {
        const currentUrl = changeInfo.url || tab.url;
        
        if (!currentUrl || currentUrl.startsWith("chrome://") || currentUrl.startsWith("edge://") || currentUrl.startsWith("about:")) {
            chrome.action.setBadgeText({ text: "", tabId: tabId });
            return;
        }
        
        await checkBackend();
        const normalizedUrl = normalizeTabUrl(currentUrl);
        const isTrusted = currentUrl !== normalizedUrl;
        const requestPayload = { url: normalizedUrl, user: "extension_realtime" };
        
        console.log("Original URL:", currentUrl);
        console.log("Normalized URL:", normalizedUrl);
        console.log("API URL:", BACKEND_API);
        console.log("Sending request to:", BACKEND_API);
        console.log("Request Payload:", requestPayload);
        console.log("Trusted Domain Detection Result:", isTrusted ? "Trusted" : "Untrusted");
        
        try {
            const response = await fetch(BACKEND_API, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(requestPayload)
            });
            
            if (response.ok) {
                const data = await response.json();
                console.log("Prediction Response:", data);
                console.log("Prediction response:", data);
                
                if (data.result === "phishing") {
                    chrome.action.setBadgeText({ text: "!", tabId: tabId });
                    chrome.action.setBadgeBackgroundColor({ color: "#ef4444", tabId: tabId });
                } else {
                    chrome.action.setBadgeText({ text: "", tabId: tabId });
                }
            } else {
                console.log("Prediction API call failed with status:", response.status);
            }
        } catch (e) {
            console.error("Prediction Error:", e);
        }
    }
});

// Optionally listen for messages from content scripts
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SUSPICIOUS_CONTENT_DETECTED") {
    console.log("Suspicious content detected on tab:", sender.tab.id);
    const currentUrl = sender.tab.url;
    if (currentUrl) {
      const normalizedUrl = normalizeTabUrl(currentUrl);
      const isTrusted = currentUrl !== normalizedUrl;
      if (isTrusted) {
        console.log("Ignored suspicious keyword trigger because domain is trusted:", normalizedUrl);
        return;
      }
    }
    chrome.action.setBadgeText({ text: "!", tabId: sender.tab.id });
    chrome.action.setBadgeBackgroundColor({ color: "#ef4444", tabId: sender.tab.id });
  }
});
