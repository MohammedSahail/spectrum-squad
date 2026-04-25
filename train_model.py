import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
import joblib

# 1. Create synthetic dataset
data = [
    # Safe Messages
    ("Hey, what time are we meeting tomorrow?", 0, "Safe"),
    ("Can you pick up some milk on your way home?", 0, "Safe"),
    ("Happy birthday! Have a great day.", 0, "Safe"),
    ("The meeting has been rescheduled to 3 PM.", 0, "Safe"),
    ("I sent the document to your email.", 0, "Safe"),
    ("Please find attached the report for this week.", 0, "Safe"),
    ("Are you coming to the party tonight?", 0, "Safe"),
    ("Thanks for the help yesterday.", 0, "Safe"),
    ("Let's grab lunch.", 0, "Safe"),
    ("Your order has been shipped.", 0, "Safe"),
    ("I just reached the station.", 0, "Safe"),
    ("Call me when you are free.", 0, "Safe"),
    ("Hi, this is Rahul. Are we still on for the movie?", 0, "Safe"),
    ("Your Amazon package has been delivered.", 0, "Safe"),
    ("Don't forget to submit the assignment by Friday.", 0, "Safe"),
    ("The weather is nice today, let's go for a walk.", 0, "Safe"),
    
    # KYC Scam
    ("Dear customer, your bank account will be blocked today. Please update your PAN KYC immediately by clicking this link: http://bit.ly/update-kyc", 1, "KYC Scam"),
    ("Urgent: Your HDFC KYC is expired. Complete verification to avoid account suspension: http://secure-kyc.tk", 1, "KYC Scam"),
    ("SBI Alert: Your account KYC verification is pending. Please complete it now to avoid block.", 1, "KYC Scam"),
    ("Your Paytm KYC is expiring today. Click here to update now or account will be blocked.", 1, "KYC Scam"),
    
    # Lottery/Prize Scam
    ("Congratulations! You have won Rs 50,000 in lucky draw. Click here to claim your prize.", 1, "Lottery/Prize Scam"),
    ("You are the lucky winner of a new car! Send Rs 5000 as processing fee to claim.", 1, "Lottery/Prize Scam"),
    ("Jio lucky draw winner: You won 25 Lakhs! Contact this number immediately.", 1, "Lottery/Prize Scam"),
    ("Your mobile number has been selected for a cash prize of ₹10,000. WhatsApp us to claim.", 1, "Lottery/Prize Scam"),
    
    # OTP Scam
    ("Please share the 6-digit OTP sent to your mobile to verify your delivery address.", 1, "OTP Scam"),
    ("I am calling from bank customer care. Please tell me the OTP you just received to unblock your card.", 1, "OTP Scam"),
    ("Your account is locked. Enter the OTP sent to your phone to unlock it.", 1, "OTP Scam"),
    
    # Job Scam
    ("Work from home and earn Rs 2000-5000 daily. No experience needed. WhatsApp us on +919876543210.", 1, "Job Scam"),
    ("Part time job offer! Earn money easily. Registration fee Rs 500. Message us now.", 1, "Job Scam"),
    ("Amazon hiring now! Earn ₹3000 per day. Click link to apply.", 1, "Job Scam"),
    ("Earn daily income by just liking YouTube videos. Join our Telegram group.", 1, "Job Scam"),
    
    # Investment Scam
    ("Double your money in 10 days! Guaranteed returns on crypto investment. Join our Telegram group.", 1, "Investment Scam"),
    ("100% assured profit. Invest Rs 1000 and get Rs 5000 in a week.", 1, "Investment Scam"),
    ("Stock tips: Buy this penny stock now and triple your money.", 1, "Investment Scam"),
    
    # Vishing/Call Scam & Impersonation
    ("Got a call saying there is a parcel in my name with illegal items and the police will arrest me.", 1, "Vishing/Call Scam"),
    ("CBI officer called and said my Aadhaar is linked to money laundering. Demanded Rs 50000.", 1, "Impersonation"),
    ("Received a call from RBI saying my account will be frozen unless I transfer funds to a safe account.", 1, "Vishing/Call Scam"),
    
    # UPI Fraud & Money Transfer
    ("Please send Rs 500 to my UPI id prize@okaxis to receive your cashback.", 1, "UPI Fraud"),
    ("I have sent you money by mistake. Please refund to this number.", 1, "Money Transfer Fraud"),
    ("Scan this QR code or pay to winner@oksbi to receive your reward.", 1, "UPI Fraud"),
    
    # Phishing
    ("Your electricity bill is unpaid. Power will be cut at 9 PM. Pay here: http://cutt.ly/pay-bill", 1, "Phishing Link"),
    ("Income tax refund approved. Click here to claim your refund: http://incometax-refund.xyz", 1, "Phishing Link"),
    ("Update your PAN card details here: http://pan-update.ml", 1, "Phishing Link")
]

df = pd.DataFrame(data, columns=['message', 'is_fraud', 'scam_type'])

# 2. Build Pipeline
pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(stop_words='english', max_features=1000)),
    ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
])

# 3. Train Model
X = df['message']
y = df['scam_type']

print("Training model on", len(df), "samples...")
pipeline.fit(X, y)
print("Model trained successfully.")

# 4. Save Model
joblib.dump(pipeline, 'fraud_model.pkl')
print("Model saved to 'fraud_model.pkl'.")
