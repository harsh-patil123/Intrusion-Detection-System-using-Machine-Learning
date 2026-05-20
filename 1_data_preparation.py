"""
Data Preparation Module for IDS
Downloads and preprocesses CICIDS2017 dataset for training
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import joblib
import warnings
warnings.filterwarnings('ignore')

class DataPreprocessor:
    """
    Handles data loading, cleaning, and preprocessing for IDS
    """
    
    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_columns = None
        
    def download_cicids2017(self, save_path='./data/'):
        """
        Download CICIDS2017 dataset from public source
        Note: You may need to download manually from: 
        https://www.unb.ca/cic/datasets/ids-2017.html
        """
        import os
        os.makedirs(save_path, exist_ok=True)
        
        print("📥 CICIDS2017 Dataset Info:")
        print("-" * 60)
        print("Download from: https://www.unb.ca/cic/datasets/ids-2017.html")
        print("\nExpected files (for training):")
        print("  - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
        print("  - Friday-WorkingHours-Morning.pcap_ISCX.csv")
        print("  - Monday-WorkingHours.pcap_ISCX.csv")
        print("  - Tuesday-WorkingHours.pcap_ISCX.csv")
        print("  - Wednesday-WorkingHours.pcap_ISCX.csv")
        print("  - Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv")
        print("  - Thursday-WorkingHours-Afternoon-Infiltration.pcap_ISCX.csv")
        print("\nPlace CSV files in:", save_path)
        print("-" * 60)
        
        return save_path
    
    def load_data(self, csv_path, nrows=None):
        """Load CSV file with efficient memory usage"""
        print(f"📂 Loading data from {csv_path}...")
        
        # Read with memory optimization
        df = pd.read_csv(csv_path, nrows=nrows)
        
        # Handle spaces in column names
        df.columns = df.columns.str.strip()
        
        print(f"   Shape: {df.shape}")
        print(f"   Columns: {df.columns.tolist()}")
        
        return df
    
    def preprocess(self, df, target_column=' Label'):
        """
        Clean and preprocess data
        """
        print("\n🔧 Preprocessing data...")
        
        # Handle spaces in column names
        df.columns = df.columns.str.strip()
        
        # Check if target column exists
        if target_column.strip() not in df.columns:
            target_column = 'Label'
        
        print(f"   Total samples: {len(df)}")
        print(f"   Missing values: {df.isnull().sum().sum()}")
        
        # Remove rows with missing values
        df = df.dropna()
        
        # Remove infinite values
        df = df.replace([np.inf, -np.inf], np.nan).dropna()
        
        # Remove duplicate rows
        df = df.drop_duplicates()
        
        print(f"   After cleaning: {len(df)}")
        
        # Separate features and labels
        X = df.drop(columns=[target_column.strip()])
        y = df[target_column.strip()]
        
        # Encode labels (BENIGN -> 0, attacks -> 1)
        y_binary = (y != 'BENIGN').astype(int)
        
        # Print label distribution
        print(f"\n📊 Label Distribution:")
        print(f"   BENIGN (0): {(y_binary == 0).sum()} ({(y_binary == 0).sum()/len(y_binary)*100:.2f}%)")
        print(f"   ATTACK (1): {(y_binary == 1).sum()} ({(y_binary == 1).sum()/len(y_binary)*100:.2f}%)")
        
        # Handle categorical features
        categorical_cols = X.select_dtypes(include=['object']).columns
        
        for col in categorical_cols:
            if col not in self.label_encoders:
                self.label_encoders[col] = LabelEncoder()
                X[col] = self.label_encoders[col].fit_transform(X[col].astype(str))
            else:
                X[col] = self.label_encoders[col].transform(X[col].astype(str))
        
        self.feature_columns = X.columns.tolist()
        
        return X, y_binary
    
    def scale_features(self, X_train, X_test=None, fit=True):
        """Normalize features using StandardScaler"""
        print("\n📏 Scaling features...")
        
        if fit:
            X_train_scaled = self.scaler.fit_transform(X_train)
        else:
            X_train_scaled = self.scaler.transform(X_train)
        
        if X_test is not None:
            X_test_scaled = self.scaler.transform(X_test)
            return X_train_scaled, X_test_scaled
        
        return X_train_scaled
    
    def prepare_training_data(self, data_path, test_size=0.2, random_state=42):
        """
        Complete pipeline to prepare training and testing data
        """
        # Load data
        df = self.load_data(data_path)
        
        # Preprocess
        X, y = self.preprocess(df)
        
        # Split data
        print(f"\n✂️ Splitting data ({test_size*100}% test)...")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        
        print(f"   Train: {X_train.shape}")
        print(f"   Test: {X_test.shape}")
        
        # Scale features
        X_train_scaled, X_test_scaled = self.scale_features(X_train, X_test, fit=True)
        
        return X_train_scaled, X_test_scaled, y_train, y_test
    
    def save_preprocessor(self, filepath='./models/preprocessor.pkl'):
        """Save scaler and encoders for inference"""
        import os
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            'scaler': self.scaler,
            'label_encoders': self.label_encoders,
            'feature_columns': self.feature_columns
        }, filepath)
        print(f"\n💾 Preprocessor saved to {filepath}")
    
    def load_preprocessor(self, filepath='./models/preprocessor.pkl'):
        """Load saved scaler and encoders for inference"""
        data = joblib.load(filepath)
        self.scaler = data['scaler']
        self.label_encoders = data['label_encoders']
        self.feature_columns = data['feature_columns']
        print(f"✅ Preprocessor loaded from {filepath}")


def prepare_sample_data_simulation():
    """
    Create a sample dataset for testing without CICIDS2017
    Useful for development/testing
    """
    print("\n⚠️  Creating SIMULATED data for testing...")
    
    np.random.seed(42)
    n_samples = 10000
    
    # Create synthetic features (normal network traffic)
    data = {
        ' Duration': np.random.exponential(0.1, n_samples),
        ' Source Port': np.random.randint(1024, 65535, n_samples),
        ' Destination Port': np.random.choice([80, 443, 22, 3306, 5432], n_samples),
        ' Protocol': np.random.choice([6, 17, 1], n_samples),  # TCP, UDP, ICMP
        ' Flow Duration': np.random.exponential(1, n_samples),
        ' Total Fwd Packets': np.random.exponential(10, n_samples),
        ' Total Bwd Packets': np.random.exponential(10, n_samples),
        ' Total Length of Fwd Packets': np.random.exponential(1000, n_samples),
        ' Total Length of Bwd Packets': np.random.exponential(1000, n_samples),
        ' Fwd Packet Length Mean': np.random.normal(500, 200, n_samples),
        ' Bwd Packet Length Mean': np.random.normal(500, 200, n_samples),
        ' Flow Bytes/s': np.random.exponential(1000, n_samples),
        ' Flow Packets/s': np.random.exponential(50, n_samples),
    }
    
    X = pd.DataFrame(data)
    
    # Create labels (80% benign, 20% attack)
    y = np.random.choice([0, 1], size=n_samples, p=[0.8, 0.2])
    y_labels = np.where(y == 0, 'BENIGN', 'DoS')
    
    df = X.copy()
    df['Label'] = y_labels
    
    print(f"✅ Simulated dataset created: {df.shape}")
    print(f"   BENIGN: {(y == 0).sum()}")
    print(f"   ATTACK: {(y == 1).sum()}")
    
    return df


if __name__ == "__main__":
    # Example usage
    print("=" * 60)
    print("IDS Data Preparation Module")
    print("=" * 60)
    
    preprocessor = DataPreprocessor()
    
    # Show download instructions
    preprocessor.download_cicids2017('./data/')
    
    # OR use simulated data for testing
    print("\n" + "=" * 60)
    print("Generating simulated data for demonstration...")
    print("=" * 60)
    
    df_sim = prepare_sample_data_simulation()
    df_sim.to_csv('./data/sample_traffic.csv', index=False)
    print("✅ Sample data saved to ./data/sample_traffic.csv")
    
    # Test preprocessing pipeline
    X_train, X_test, y_train, y_test = preprocessor.prepare_training_data(
        './data/sample_traffic.csv'
    )
    
    preprocessor.save_preprocessor('./models/preprocessor.pkl')
    
    print("\n" + "=" * 60)
    print("Data preparation complete!")
    print("=" * 60)
