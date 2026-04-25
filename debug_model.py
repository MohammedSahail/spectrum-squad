import joblib
import os

print("Current directory:", os.getcwd())
print("Files in directory:", os.listdir('.'))

try:
    model = joblib.load('fraud_model.pkl')
    print("Model loaded successfully")
    print("Model type:", type(model))

    # Test prediction
    test_msg = "Congratulations! You have won Rs 50,000 in lucky draw. Click here to claim your prize."
    prediction = model.predict([test_msg])
    print("Test prediction:", prediction)

except Exception as e:
    print("Error:", e)