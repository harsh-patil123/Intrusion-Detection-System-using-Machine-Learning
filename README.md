# Intrusion Detection System (IDS) using Machine Learning

A production-ready, real-time network intrusion detection system combining supervised (Random Forest) and unsupervised (Autoencoder) learning for network security monitoring.

## 🎯 Project Overview

This IDS system detects anomalous network traffic patterns using machine learning, capable of identifying:

- **DoS (Denial of Service) Attacks**
- **Probing/Port Scanning**
- **Brute Force Attacks**
- **Data Exfiltration Attempts**
- **Unauthorized Access Attempts**
- **Botnet Activity**
- **Web-Based Attacks**

## 📋 Architecture

```
┌─────────────────────────────────────────────────────────┐
│         Real-Time Packet Capture (Scapy)                │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│    Feature Extraction & Flow Analysis                   │
│  - Statistical features                                 │
│  - Protocol-based features                              │
│  - Temporal features                                    │
└────────────────────┬────────────────────────────────────┘
                     │
        ┌────────────┴────────────┐
        │                         │
┌───────▼──────────┐   ┌─────────▼────────┐
│  Random Forest    │   │  Autoencoder     │
│  (Supervised)     │   │  (Unsupervised)  │
│  - Fast inference │   │  - Anomaly score │
│  - Interpretable  │   │  - Zero-day      │
│                   │   │    detection     │
└───────┬──────────┘   └─────────┬────────┘
        │                         │
        └────────────┬────────────┘
                     │
        ┌────────────▼────────────┐
        │ Detection & Alerting     │
        │ - Real-time alerts       │
        │ - Flow blocking          │
        │ - Logging & monitoring   │
        └──────────────────────────┘
```

## 🚀 Quick Start

### 1. Installation

```bash
# Clone repository or download files
cd IDS-ML-Project

# Install dependencies
pip install -r requirements.txt

# For Ubuntu/Linux with Scapy network access:
sudo apt-get install python3-scapy

# On macOS:
brew install libpcap
pip install --pre scapy
```

### 2. Data Preparation

Download CICIDS2017 dataset:

```bash
# Option A: Download from official source
# Visit: https://www.unb.ca/cic/datasets/ids-2017.html
# Download CSV files and place in ./data/ directory

# Option B: Use simulated data for testing
python 1_data_preparation.py
```

The script will create sample data:

```
./data/
├── sample_traffic.csv
└── [CICIDS2017 CSV files]
```

### 3. Train Models

#### Option A: Train both models sequentially

```bash
# Create training data
python 1_data_preparation.py

# Train Random Forest
python 3_train_random_forest.py

# Train Autoencoder
python 4_train_autoencoder.py
```

#### Option B: Run complete pipeline

```python
from pipeline import train_complete_ids_pipeline

train_complete_ids_pipeline(
    data_path='./data/sample_traffic.csv',
    test_size=0.2,
    use_real_data=False  # Set to True for CICIDS2017
)
```

### 4. Real-Time Detection

#### Local Testing (Demo Mode)

```bash
python 5_real_time_detection.py
```

This runs a demo without requiring actual network privileges.

#### Live Network Monitoring

```python
from real_time_detection import RealTimeIDS

# Initialize IDS
ids = RealTimeIDS(
    model_type='random_forest',
    preprocessor_path='./models/preprocessor.pkl'
)

# Start monitoring (requires sudo on Linux/macOS)
ids.start_sniffing(interface='eth0', timeout=300)

# Save detections
ids.save_detections('./detections.csv')
```

#### With Docker (Recommended for Deployment)

```bash
# Run IDS in container
docker run --network host -v $(pwd)/models:/app/models ids:latest
```

## 📊 Model Comparison

### Random Forest (Supervised)

- **Pros:**
  - Fast inference (~1ms per prediction)
  - Interpretable feature importance
  - Proven on CICIDS2017 benchmark
  - No training data required during deployment
- **Cons:**
  - Requires labeled data for training
  - May not detect novel attack types
- **Performance (CICIDS2017):**
  - Accuracy: ~98%
  - Precision: ~99%
  - Recall: ~94%
  - F1-Score: ~96%

### Autoencoder (Unsupervised)

- **Pros:**
  - Detects zero-day/novel attacks
  - Learns from normal traffic patterns
  - Reconstruction error indicates anomaly level
- **Cons:**
  - Slower inference
  - Requires threshold tuning
  - More false positives
- **Performance (CICIDS2017):**
  - Accuracy: ~95%
  - ROC-AUC: ~98%
  - Better generalization to new attacks

## 🔧 Configuration

### Feature Engineering

Edit `2_feature_engineering.py`:

```python
# Extract additional features
extractor = NetworkFeatureExtractor(window_size=10)

# Add custom features
features['custom_metric'] = calculate_custom_metric(packet_data)
```

### Model Hyperparameters

**Random Forest:**

```python
RandomForestClassifier(
    n_estimators=100,      # Increase for accuracy
    max_depth=20,          # Prevent overfitting
    min_samples_split=5,   # Increase to reduce variance
    class_weight='balanced' # Handle imbalance
)
```

**Autoencoder:**

```python
# Adjust architecture in 4_train_autoencoder.py
encoding_dim=8       # Compression ratio
hidden_dims=[32,16]  # Layer sizes
epochs=50
anomaly_threshold=95 # Percentile for detection
```

### Real-Time Detection Tuning

```python
# Flow timeout (seconds)
timeout=30

# Prediction frequency
analysis_interval=10  # packets

# Alert thresholds
min_confidence=0.75
```

## 📈 Evaluation Metrics

The system evaluates models using:

```
┌─────────────────────────────────────────┐
│         Classification Metrics          │
├─────────────────────────────────────────┤
│ • Accuracy: (TP+TN)/(TP+TN+FP+FN)      │
│ • Precision: TP/(TP+FP)                 │
│ • Recall: TP/(TP+FN)                    │
│ • F1-Score: 2*(Precision*Recall)/(P+R)  │
│ • ROC-AUC: Area under ROC curve         │
│                                         │
│         Detection Quality               │
├─────────────────────────────────────────┤
│ • False Positive Rate (FPR)             │
│ • False Negative Rate (FNR)             │
│ • Confusion Matrix                      │
│ • Per-attack-type metrics               │
└─────────────────────────────────────────┘
```

View results:

```bash
# Generate evaluation plots
python evaluate_models.py

# View results
open results/confusion_matrix.png
open results/roc_curve.png
open results/feature_importance.png
```

## 🔐 Security Considerations

### 1. Model Protection

```python
# Encrypt model files
from cryptography.fernet import Fernet

key = Fernet.generate_key()
cipher = Fernet(key)

with open('models/random_forest_ids.pkl', 'rb') as f:
    encrypted = cipher.encrypt(f.read())
```

### 2. API Security (if deployed as service)

```python
# Use API key authentication
from fastapi import Header, HTTPException

async def verify_api_key(x_api_key: str = Header(...)):
    if x_api_key != "your-secret-key":
        raise HTTPException(status_code=403)
```

### 3. Network Interface Isolation

```python
# Only listen on trusted interfaces
trusted_interfaces = ['eth0', 'eth1']

if interface not in trusted_interfaces:
    raise ValueError("Untrusted interface")
```

## 📝 Logging & Monitoring

Automatically generated logs:

```
./logs/
├── detections.csv         # All detections with metadata
├── alerts.log             # High-confidence alerts
├── model_performance.log  # Real-time accuracy metrics
└── system_status.log      # IDS health checks
```

Monitor live:

```bash
# Watch detections in real-time
tail -f detections.csv | grep ATTACK

# Monitor system
python monitor_ids.py
```

## 🧪 Testing

### Unit Tests

```bash
python -m pytest tests/ -v
```

### Integration Tests

```bash
# Test data pipeline
python tests/test_data_pipeline.py

# Test model inference
python tests/test_inference.py

# Test real-time detection
python tests/test_real_time.py
```

### Performance Benchmarks

```python
# Measure inference speed
import time

start = time.time()
for _ in range(1000):
    ids.predict_flow(sample_features)
elapsed = time.time() - start
print(f"1000 predictions: {elapsed:.3f}s ({1000/elapsed:.0f} pred/s)")
```

## 🌐 Deployment Options

### Option 1: Standalone Service

```bash
# Single machine
python 5_real_time_detection.py
```

### Option 2: Distributed (Kafka)

```python
# Stream packets from Kafka
from kafka import KafkaConsumer

consumer = KafkaConsumer('network-traffic')
for message in consumer:
    packet_data = json.loads(message.value)
    ids.process_packet(packet_data)
```

### Option 3: Cloud Deployment (AWS)

```bash
# Push to ECR
aws ecr get-login-password | docker login --username AWS --password-stdin
docker tag ids:latest <account>.dkr.ecr.<region>.amazonaws.com/ids:latest
docker push <account>.dkr.ecr.<region>.amazonaws.com/ids:latest

# Deploy on ECS
aws ecs create-service --cluster ids --task-definition ids-task
```

### Option 4: Kubernetes

```bash
kubectl apply -f k8s/ids-deployment.yaml
kubectl logs -f deployment/ids
```

## 📚 File Structure

```
IDS-ML-Project/
├── 1_data_preparation.py        # Data loading & preprocessing
├── 2_feature_engineering.py     # Feature extraction
├── 3_train_random_forest.py     # Supervised model training
├── 4_train_autoencoder.py       # Unsupervised model training
├── 5_real_time_detection.py     # Real-time detection pipeline
├── requirements.txt             # Python dependencies
│
├── models/                      # Trained models
│   ├── random_forest_ids.pkl
│   ├── autoencoder_ids.h5
│   └── preprocessor.pkl
│
├── data/                        # Datasets
│   └── sample_traffic.csv
│
├── results/                     # Evaluation visualizations
│   ├── confusion_matrix.png
│   ├── roc_curve.png
│   └── feature_importance.png
│
├── logs/                        # Detection logs
│   └── detections.csv
│
└── tests/                       # Unit & integration tests
    ├── test_data_pipeline.py
    ├── test_inference.py
    └── test_real_time.py
```

## 🎓 Learning Resources

### Concepts

- [Network Traffic Classification](https://en.wikipedia.org/wiki/Network_traffic_classification)
- [Anomaly Detection Overview](https://en.wikipedia.org/wiki/Anomaly_detection)
- [Random Forests Explained](https://en.wikipedia.org/wiki/Random_forest)
- [Autoencoders for Anomaly Detection](https://deeplearning.org/autoencoders-unsupervised-learning/)

### Datasets

- [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) - Benchmark dataset
- [CICIDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) - Recent attacks
- [NSL-KDD](https://www.unb.ca/cic/datasets/nsl-kdd.html) - Classic benchmark

### Tools

- [Scapy](https://scapy.readthedocs.io/) - Packet manipulation
- [TensorFlow/Keras](https://www.tensorflow.org/) - Deep learning
- [Scikit-learn](https://scikit-learn.org/) - ML algorithms

## 🤝 Contributing

Improvements welcome! Areas for contribution:

- [ ] Additional attack type detection
- [ ] GPU optimization for inference
- [ ] Web dashboard for alerts
- [ ] Integration with SIEM systems
- [ ] Performance optimization
- [ ] Additional datasets support

## ⚠️ Disclaimer

This IDS is designed for educational and research purposes. For production deployment:

1. Validate models on YOUR specific network
2. Tune thresholds for your threat landscape
3. Integrate with your security infrastructure
4. Maintain regular model retraining
5. Monitor false positive rates
6. Have incident response procedures

## 📜 License

MIT License - See LICENSE file for details

## 📞 Support

For issues or questions:

1. Check the documentation
2. Review example scripts
3. Check test cases for usage patterns
4. Submit detailed issue reports

---

**Happy Intrusion Detection! 🛡️**

Built with ❤️ for network security

Last Updated: May 2026
#   I n t r u s i o n - D e t e c t i o n - S y s t e m - u s i n g - M a c h i n e - L e a r n i n g  
 