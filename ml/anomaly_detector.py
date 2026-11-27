
import pandas as pd
from sklearn.ensemble import IsolationForest


# Normal network activity.
# Include low-volume activity similar to the dashboard's Normal Test.
normal_data = [
    # Low-volume normal activity
    [0, 0, 0],
    [1, 0, 500],
    [2, 0, 800],
    [3, 0, 1000],
    [5, 0, 1200],
    [5, 0, 1200],
    [5, 0, 1200],
    [6, 0, 1500],
    [8, 0, 2000],
    [10, 0, 3000],

    # Typical normal activity
    [10, 0, 20000],
    [20, 1, 50000],
    [15, 0, 30000],
    [30, 1, 70000],
    [25, 0, 40000],
    [18, 1, 35000],
    [12, 0, 25000],
    [35, 1, 80000],
    [22, 0, 45000],
    [28, 1, 60000],
    [16, 0, 32000],
    [40, 1, 90000],
    [24, 0, 48000],
    [32, 1, 75000],
    [14, 0, 28000],
    [26, 1, 55000],
    [19, 0, 38000],
    [36, 1, 85000],
    [21, 0, 42000],
    [29, 1, 65000],

    # Additional normal variations
    [4, 0, 2500],
    [7, 1, 4000],
    [12, 0, 10000],
    [18, 0, 22000],
    [25, 1, 45000],
    [38, 0, 85000],
]


# Convert training data into a DataFrame
training_data = pd.DataFrame(
    normal_data,
    columns=[
        "connection_count",
        "failed_logins",
        "bytes_sent",
    ],
)


# Train the anomaly detection model
model = IsolationForest(
    contamination=0.05,
    random_state=42,
    n_estimators=200,
)

model.fit(training_data)


def detect_anomaly(network_activity):
    """Detect unusual network activity using machine learning."""

    features = pd.DataFrame([{
        "connection_count": network_activity["connection_count"],
        "failed_logins": network_activity["failed_logins"],
        "bytes_sent": network_activity["bytes_sent"],
    }])

    prediction = model.predict(features)

    if prediction[0] == -1:
        return {
            "anomaly": True,
            "message": "Machine learning detected unusual activity",
        }

    return {
        "anomaly": False,
        "message": "Activity appears normal to the ML model",
    }


if __name__ == "__main__":
    test_activities = [
        {
            "name": "Dashboard normal test",
            "activity": {
                "connection_count": 5,
                "failed_logins": 0,
                "bytes_sent": 1200,
            },
        },
        {
            "name": "Typical normal activity",
            "activity": {
                "connection_count": 20,
                "failed_logins": 1,
                "bytes_sent": 50000,
            },
        },
        {
            "name": "Unusual activity",
            "activity": {
                "connection_count": 250,
                "failed_logins": 10,
                "bytes_sent": 5000000,
            },
        },
    ]

    for test in test_activities:
        result = detect_anomaly(test["activity"])

        print("\nTest:", test["name"])
        print("Activity:", test["activity"])
        print("ML result:", result)
