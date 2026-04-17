import requests

def send_slack_message(webhook_url, message):
    payload = {"text": message}
    response = requests.post(webhook_url, json=payload)
    return response.status_code

# This allows you to test it individually
if __name__ == "__main__":
    test_url = "YOUR_WEBHOOK_HERE"
    send_slack_message(test_url, "SOC Pipeline Test: slack_alert.py is now live!")