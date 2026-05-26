console.log("Popup JS initialized");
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

document.addEventListener("DOMContentLoaded", async () => {
    console.log("Popup loaded");
    await checkBackend();

    const urlDisplay = document.getElementById("current-url");
    const loadingState = document.getElementById("loading-state");
    const safeState = document.getElementById("safe-state");
    const phishState = document.getElementById("phish-state");
    const errorState = document.getElementById("error-state");
    const warningActions = document.getElementById("warning-actions");
    const btnShowWarning = document.getElementById("btn-show-warning");
    
    let currentTabId = null;

    try {
        // Get current active tab
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.url) throw new Error("Could not detect URL");
        
        currentTabId = tab.id;
        const currentUrl = tab.url;
        urlDisplay.textContent = currentUrl;
        
        // Don't scan internal chrome pages
        if (currentUrl.startsWith("chrome://") || currentUrl.startsWith("edge://") || currentUrl.startsWith("about:")) {
            loadingState.classList.add("hidden");
            document.getElementById("error-text").textContent = "Internal browser pages are safe.";
            errorState.classList.remove("hidden");
            return;
        }

        const normalizedUrl = normalizeTabUrl(currentUrl);
        const isTrusted = currentUrl !== normalizedUrl;
        const requestPayload = { url: normalizedUrl, user: "extension_user" };

        console.log("Original URL:", currentUrl);
        console.log("Normalized URL:", normalizedUrl);
        console.log("API URL:", BACKEND_API);
        console.log("Sending request to:", BACKEND_API);
        console.log("Request Payload:", requestPayload);
        console.log("Trusted Domain Detection Result:", isTrusted ? "Trusted" : "Untrusted");

        // Call Backend API
        const response = await fetch(BACKEND_API, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(requestPayload)
        });
        
        if (!response.ok) throw new Error("Server returned an error");
        const data = await response.json();
        
        console.log("Prediction Response:", data);
        console.log("Prediction response:", data);

        loadingState.classList.add("hidden");
        
        const isPhish = data.result === "phishing";
        const prob = data.probability || (isPhish ? 0.95 : 0.05);
        const pct = Math.round(prob * 100);
        
        if (isPhish) {
            phishState.classList.remove("hidden");
            document.getElementById("phish-confidence").textContent = `${pct}%`;
        } else {
            safeState.classList.remove("hidden");
            document.getElementById("safe-confidence").textContent = `${pct}%`;
        }
        
    } catch (err) {
        console.error("Prediction Error:", err);
        loadingState.classList.add("hidden");
        errorState.classList.remove("hidden");
        document.getElementById("error-text").textContent = err.message || "Failed to connect to backend API.";
    }

    // Button Listeners
    document.getElementById("btn-continue").addEventListener("click", () => {
        window.close(); // Close popup
    });
    
    document.getElementById("btn-close-tab").addEventListener("click", () => {
        if (currentTabId) {
            chrome.tabs.remove(currentTabId);
        }
        window.close();
    });
    
    btnShowWarning.addEventListener("click", () => {
        btnShowWarning.classList.add("hidden");
        warningActions.classList.remove("hidden");
    });
    
    document.getElementById("btn-ignore").addEventListener("click", () => {
        window.close();
    });
});
