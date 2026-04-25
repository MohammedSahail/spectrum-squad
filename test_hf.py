import urllib.request
import json
req = urllib.request.Request(
    'https://api-inference.huggingface.co/models/mariagrandury/roberta-base-finetuned-sms-spam-detection',
    data=json.dumps({"inputs": "Win free cash now!"}).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
try:
    print(urllib.request.urlopen(req).read())
except Exception as e:
    print(e)
