from app import detect_fraud

msg1 = "Hey, what time are we meeting tomorrow?"
res1 = detect_fraud(msg1)
print(f"Message: {msg1}\nScore: {res1[0]}\nReasons: {res1[1]}\nScam Types: {res1[2]}\n")

msg2 = "Congratulations! You have won Rs 50,000 in lucky draw. Click here to claim your prize."
res2 = detect_fraud(msg2)
print(f"Message: {msg2}\nScore: {res2[0]}\nReasons: {res2[1]}\nScam Types: {res2[2]}\n")
