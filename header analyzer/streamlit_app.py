import streamlit as st
import re

st.markdown("""
<style>
body {
    background-color: #0e1117;
}
.main {
    background-color: #0e1117;
}
.stTextArea textarea {
    background-color: #1e1e2f;
    color: white;
    border-radius: 10px;
}
.stButton button {
    background: linear-gradient(90deg, #ff4b2b, #ff416c);
    color: white;
    border-radius: 10px;
    height: 3em;
    width: 100%;
    font-size: 16px;
}
.stMetric {
    background-color: #1e1e2f;
    padding: 10px;
    border-radius: 10px;
}
</style>
""", unsafe_allow_html=True)

st.markdown("## 🛡️ AI-Powered Email Forensics Tool")
st.markdown("Detect spoofing, phishing & malicious email activity instantly.")

# ---------------- PAGE SETUP ---------------- #
st.set_page_config(page_title="Email Header Analyzer", layout="wide")
st.title("📧 Email Header Security Analyzer")

# ---------------- INPUT ---------------- #
raw_input = st.text_area("Paste Raw Email Headers", height=300)

# ---------------- PARSER ---------------- #
def parse_headers(raw):
    raw = raw.replace("\r\n", "\n")

    def extract(pattern):
        match = re.search(pattern, raw, re.IGNORECASE)
        return match.group(1).strip() if match else None

    headers = {
        "From": extract(r"From:\s*(.*)"),
        "To": extract(r"To:\s*(.*)"),
        "Subject": extract(r"Subject:\s*(.*)"),
        "Return-Path": extract(r"Return-Path:\s*(.*)"),
        "Message-ID": extract(r"Message-ID:\s*(.*)"),
        "Received": re.findall(r"Received:\s*(.*)", raw, re.IGNORECASE),
    }

    auth_match = re.search(r"Authentication-Results:(.*)", raw, re.IGNORECASE | re.DOTALL)
    headers["Authentication"] = auth_match.group(1) if auth_match else ""

    return headers

# ---------------- AUTH CHECK ---------------- #
def check_auth(auth_text):
    auth_text = auth_text.lower()

    spf = "none"
    dkim = "none"
    dmarc = "none"

    if "spf=pass" in auth_text:
        spf = "pass"
    elif "spf=fail" in auth_text:
        spf = "fail"
    elif "spf=neutral" in auth_text:
        spf = "neutral"

    if "dkim=pass" in auth_text:
        dkim = "pass"
    elif "dkim=fail" in auth_text:
        dkim = "fail"

    if "dmarc=pass" in auth_text:
        dmarc = "pass"
    elif "dmarc=fail" in auth_text:
        dmarc = "fail"

    return spf, dkim, dmarc

# ---------------- SPOOF DETECTION ---------------- #
def detect_spoof(from_addr, return_path):
    if from_addr and return_path:
        try:
            from_domain = from_addr.split("@")[-1].replace(">", "").strip().lower()
            return_domain = return_path.split("@")[-1].replace(">", "").strip().lower()
            return from_domain != return_domain
        except:
            return False
    return False

# ---------------- RISK SCORE ---------------- #
def calculate_risk(spf, dkim, dmarc, received, spoofed):
    score = 0

    if spf == "fail":
        score += 30
    elif spf == "neutral":
        score += 10

    if dkim == "fail":
        score += 30
    elif dkim == "none":
        score += 15

    if dmarc == "fail":
        score += 40
    elif dmarc == "none":
        score += 20

    if not received:
        score += 20

    if spoofed:
        score += 25

    return min(score, 100)

# ---------------- VERDICT ---------------- #
def get_verdict(score):
    if score <= 30:
        return "Safe"
    elif score <= 70:
        return "Suspicious"
    else:
        return "Malicious"

# ---------------- MAIN BUTTON ---------------- #
if st.button("Analyze"):

    if len(raw_input.strip()) < 50:
        st.error("⚠️ Please paste full email headers (not just an email address)")
    else:
        parsed = parse_headers(raw_input)

        spf, dkim, dmarc = check_auth(parsed["Authentication"])

        spoofed = detect_spoof(parsed["From"], parsed["Return-Path"])

        score = calculate_risk(spf, dkim, dmarc, parsed["Received"], spoofed)

        verdict = get_verdict(score)

        # -------- SUMMARY -------- #
        st.subheader("🔍 Summary")

        c1, c2, c3 = st.columns(3)
        c1.metric("SPF", spf)
        c2.metric("DKIM", dkim)
        c3.metric("DMARC", dmarc)

        st.metric("Risk Score", score)

        if verdict == "Safe":
            st.success("✅ Safe Email")
        elif verdict == "Suspicious":
            st.warning("⚠️ Suspicious Email")
        else:
            st.error("🚨 Malicious Email")

        if spoofed:
            st.error("⚠️ Spoofing Detected (From ≠ Return-Path)")

        # -------- RECEIVED -------- #
        st.subheader("📡 Received Chain")

        if parsed["Received"]:
            for r in parsed["Received"]:
                st.write("➡️", r)
        else:
            st.warning("No Received headers found")

        # -------- DETAILS -------- #
        st.subheader("📊 Full Details")

        st.json({
            "Parsed Headers": parsed,
            "SPF": spf,
            "DKIM": dkim,
            "DMARC": dmarc,
            "Spoofing": spoofed,
            "Risk Score": score,
            "Verdict": verdict
        })