# Quick Start Guide - IDS Machine Learning Project

## ⚡ 5-Minute Setup

### Step 1: Install Python (if not already installed)
```bash
# Check if Python 3.8+ is installed
python3 --version

# If not, install from https://www.python.org/
```

### Step 2: Create Project Directory
```bash
mkdir IDS-ML-Project
cd IDS-ML-Project
```

### Step 3: Download Project Files
Place all downloaded files (.py files and requirements.txt) in the project directory.

### Step 4: Create Virtual Environment (Recommended)
```bash
# Create virtual environment
python3 -m venv venv

# Activate it
# On Linux/macOS:
source venv/bin/activate

# On Windows:
venv\Scripts\activate
```

### Step 5: Install Dependencies
```bash
pip install -r requirements.txt
```

⏱️ This takes 2-5 minutes depending on internet speed.

---

## 🚀 Run Complete Pipeline (Recommended)

Run everything in one command:

```bash
python pipeline.py
```

**What happens:**
1. ✅ Generates simulated network traffic data
2. ✅ Prepares training/test sets
3. ✅ Trains Random Forest model
4. ✅ Trains Autoencoder model
5. ✅ Compares both models
6. ✅ Shows sample predictions
7. ✅ Generates reports

**Expected output:**
- Models saved to `./models/`
- Visualizations saved to `./results/`
- Report saved to `./results/training_report.txt`

---

## 🎯 Step-by-Step Manual Process

If you want to understand each step, run them individually:

### Step A: Prepare Data
```bash
python 1_data_preparation.py
```

Output:
- Creates `./data/sample_traffic.csv`
- Creates `./models/preprocessor.pkl`

### Step B: Train Random Forest
```bash
python 3_train_random_forest.py
```

Output:
- Trains and saves `./models/random_forest_ids.pkl`
- Generates confusion matrix and ROC curve plots

### Step C: Train Autoencoder
```bash
python 4_train_autoencoder.py
```

Output:
- Trains and saves `./models/autoencoder_ids.h5`
- Generates anomaly detection plots

### Step D: Try Real-Time Detection (Demo)
```bash
python 5_real_time_detection.py
```

Output:
- Simulates live traffic
- Shows detection pipeline in action
- No special network privileges needed

---

## 📊 View Results

After training, check the generated files:

### Visualizations
```bash
# Open plots (macOS/Linux)
open results/cm_random_forest.png
open results/roc_random_forest.png
open results/feature_importance.png

# Or on Windows
start results\cm_random_forest.png
```

### Reports
```bash
# View comparison
cat results/model_comparison.csv

# View detailed report
cat results/training_report.txt
```

---

## 🔧 Common Issues & Solutions

### Issue: "ModuleNotFoundError: No module named 'scapy'"

**Solution:**
```bash
pip install scapy

# On Linux/macOS, may also need:
sudo apt-get install libpcap-dev  # Linux
brew install libpcap              # macOS
```

---

### Issue: "Permission denied" when running real-time detection

**Solution:**
This requires network access. On Linux/macOS:
```bash
sudo python 5_real_time_detection.py
```

For demo mode (no privileges needed):
Just run `python 5_real_time_detection.py` - it simulates traffic.

---

### Issue: "Out of memory" during training on large datasets

**Solution:**
Reduce dataset size:
```python
# In pipeline.py, modify:
nrows=10000  # Process first 10,000 rows instead of entire dataset
```

---

### Issue: "Cannot find CICIDS2017 data"

**Solution:**
Use the built-in sample data generator:
```bash
# This is default, just run:
python pipeline.py
```

To use real CICIDS2017:
1. Download from: https://www.unb.ca/cic/datasets/ids-2017.html
2. Place CSV files in `./data/` folder
3. Run: `python pipeline.py --real-data`

---

## 📈 Understanding the Output

### Model Performance Metrics

**Accuracy:** What % of predictions were correct?
- Good: > 95%
- Expected: 90-99%

**Precision:** Of detected attacks, how many were real?
- Good: > 90%
- Meaning: Reduces false alarms

**Recall:** Of real attacks, how many did we find?
- Good: > 95%
- Meaning: Don't miss attacks

**F1-Score:** Balance of Precision and Recall
- Good: > 90%
- Use this to compare models

**ROC-AUC:** Overall discriminative ability
- Good: > 95% (0.95)
- Range: 0.5 (random) to 1.0 (perfect)

---

## 🎓 Next Steps After Training

### 1. Deploy to Production
```bash
# Monitor live network (requires admin)
sudo python 5_real_time_detection.py
```

### 2. Analyze Results
```bash
# View detections
cat logs/detections.csv

# Find attacks
grep ATTACK logs/detections.csv
```

### 3. Retrain Model Monthly
```bash
python pipeline.py --real-data
```

### 4. Integrate with Security Tools
```python
# Example: Send alerts to Slack
import requests

def send_alert(detection):
    requests.post('https://hooks.slack.com/...', json={
        'text': f'🚨 Attack detected from {detection["src_ip"]}'
    })
```

---

## 💡 Tips for Best Results

1. **Use Real Data**
   - Results improve significantly with actual network traffic
   - Start with CICIDS2017, then test on your network

2. **Tune Thresholds**
   - Adjust anomaly detection threshold based on your network
   - Higher = fewer false alarms but may miss attacks

3. **Monitor False Positive Rate**
   - Track alerts that are actually benign
   - Retrain or adjust thresholds if > 5%

4. **Ensemble Approach**
   - Use both Random Forest and Autoencoder
   - Alert only when both agree (high confidence)

5. **Continuous Learning**
   - Collect real detections
   - Retrain monthly with new data
   - Keep models current

---

## 📚 Learning More

### Understanding Each Component

**1. Data Preparation (1_data_preparation.py)**
- Loads network traffic data
- Cleans and normalizes features
- Splits into train/test sets

**2. Feature Engineering (2_feature_engineering.py)**
- Extracts 20+ features from packets
- Examples: packet count, byte rate, protocol type
- These features feed into models

**3. Random Forest (3_train_random_forest.py)**
- Fast, tree-based classifier
- Learns patterns from labeled examples
- Output: Attack/Benign prediction

**4. Autoencoder (4_train_autoencoder.py)**
- Neural network that learns normal traffic
- Flags anything too different
- Output: Anomaly score

**5. Real-Time Detection (5_real_time_detection.py)**
- Captures live network packets
- Extracts features on the fly
- Feeds to trained models
- Generates alerts

---

## 🚨 When Something Goes Wrong

1. **Check error message carefully**
   - Often tells you exact problem
   - Google the error message

2. **Check internet connection**
   - Required for downloading datasets
   - Required for pip install

3. **Verify file structure**
   ```bash
   # You should have these files:
   ls -la | grep .py
   # Should show: 1_data_preparation.py, 2_feature_engineering.py, etc.
   ```

4. **Check Python version**
   ```bash
   python3 --version
   # Should be 3.8 or higher
   ```

5. **Recreate virtual environment**
   ```bash
   rm -rf venv
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

---

## ✅ Success Checklist

After completing this guide, you should have:

- [ ] Python 3.8+ installed
- [ ] Virtual environment created
- [ ] All dependencies installed
- [ ] Project files in correct folder
- [ ] Data preparation completed
- [ ] Random Forest model trained
- [ ] Autoencoder model trained
- [ ] Models saved in ./models/
- [ ] Visualizations in ./results/
- [ ] Report generated
- [ ] Real-time detection working (demo mode)

---

## 🎉 You're Ready!

Your IDS system is now:
- ✅ Trained on realistic data
- ✅ Evaluated with multiple metrics
- ✅ Ready for real-time deployment
- ✅ Documented and reproducible

**Next:** Deploy to your network and start detecting threats! 🛡️

---

## 📞 Troubleshooting

Can't figure something out? Try:

1. **Run individual steps** to find which part fails
2. **Read error messages carefully** - they're usually helpful
3. **Check file paths** - especially for data files
4. **Verify dependencies** - `pip list | grep keras`
5. **Review examples** in the code comments

---

**Good luck, and happy threat hunting! 🔍🛡️**
