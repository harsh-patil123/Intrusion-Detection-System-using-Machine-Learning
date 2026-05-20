"""
Autoencoder Model for Unsupervised Anomaly Detection in IDS
Detects anomalous network traffic patterns using reconstruction error
"""

import numpy as np
import pandas as pd
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
from sklearn.metrics import roc_auc_score, roc_curve, confusion_matrix, classification_report
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

class AnomalyDetectionAutoencoder:
    """
    Autoencoder for unsupervised anomaly detection
    Learns to reconstruct normal traffic, flags high reconstruction error as anomalies
    """
    
    def __init__(self, input_dim, encoding_dim=8, hidden_dims=[32, 16]):
        """
        Args:
            input_dim: Number of input features
            encoding_dim: Bottleneck dimension
            hidden_dims: Hidden layer dimensions
        """
        
        self.input_dim = input_dim
        self.encoding_dim = encoding_dim
        self.hidden_dims = hidden_dims
        self.model = None
        self.encoder = None
        self.anomaly_threshold = None
        self.is_trained = False
        
        self._build_model()
    
    def _build_model(self):
        """Construct autoencoder architecture"""
        
        # Encoder
        encoder_inputs = keras.Input(shape=(self.input_dim,))
        
        x = encoder_inputs
        for hidden_dim in self.hidden_dims:
            x = layers.Dense(hidden_dim, activation='relu')(x)
            x = layers.BatchNormalization()(x)
            x = layers.Dropout(0.2)(x)
        
        encoded = layers.Dense(self.encoding_dim, activation='relu', name='encoding')(x)
        
        # Decoder
        x = encoded
        for hidden_dim in reversed(self.hidden_dims):
            x = layers.Dense(hidden_dim, activation='relu')(x)
            x = layers.BatchNormalization()(x)
            x = layers.Dropout(0.2)(x)
        
        decoded = layers.Dense(self.input_dim, activation='sigmoid')(x)
        
        # Full autoencoder
        self.model = keras.Model(encoder_inputs, decoded)
        self.encoder = keras.Model(encoder_inputs, encoded)
        
        # Compile
        self.model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=0.001),
            loss='mse'
        )
        
        print("\n🏗️ Autoencoder Architecture:")
        self.model.summary()
    
    def train(self, X_train, X_val=None, epochs=50, batch_size=32, verbose=1):
        """
        Train autoencoder on normal traffic data
        
        Args:
            X_train: Training data (should be mostly benign)
            X_val: Validation data
            epochs: Number of training epochs
            batch_size: Batch size
            verbose: Verbosity level
        """
        
        print("\n" + "=" * 60)
        print("Training Autoencoder for Anomaly Detection")
        print("=" * 60)
        
        print(f"📊 Training data shape: {X_train.shape}")
        if X_val is not None:
            print(f"📊 Validation data shape: {X_val.shape}")
        
        # Callbacks
        callbacks = [
            keras.callbacks.EarlyStopping(
                monitor='val_loss' if X_val is not None else 'loss',
                patience=10,
                restore_best_weights=True
            ),
            keras.callbacks.ReduceLROnPlateau(
                monitor='val_loss' if X_val is not None else 'loss',
                factor=0.5,
                patience=5,
                min_lr=1e-6
            )
        ]
        
        # Train
        print("\n🤖 Training...")
        history = self.model.fit(
            X_train, X_train,
            epochs=epochs,
            batch_size=batch_size,
            validation_data=(X_val, X_val) if X_val is not None else None,
            callbacks=callbacks,
            verbose=verbose
        )
        
        self.is_trained = True
        print("✅ Training complete!")
        
        return history
    
    def calculate_reconstruction_error(self, X):
        """Calculate MSE reconstruction error for samples"""
        reconstructions = self.model.predict(X, verbose=0)
        mse = np.mean(np.power(X - reconstructions, 2), axis=1)
        return mse
    
    def set_anomaly_threshold(self, X_normal, percentile=95):
        """
        Set anomaly threshold based on normal traffic reconstruction error
        
        Args:
            X_normal: Samples known to be normal
            percentile: Percentile of reconstruction error to use as threshold
        """
        
        errors = self.calculate_reconstruction_error(X_normal)
        self.anomaly_threshold = np.percentile(errors, percentile)
        
        print(f"\n🎯 Anomaly Detection Threshold:")
        print(f"   Percentile: {percentile}")
        print(f"   Threshold: {self.anomaly_threshold:.6f}")
        print(f"   Mean error: {np.mean(errors):.6f}")
        print(f"   Std error: {np.std(errors):.6f}")
        
        return self.anomaly_threshold
    
    def predict_anomalies(self, X, return_scores=False):
        """
        Detect anomalies based on reconstruction error
        
        Args:
            X: Input samples
            return_scores: If True, return error scores
        
        Returns:
            Predictions (0=Normal, 1=Anomaly) and optionally error scores
        """
        
        if self.anomaly_threshold is None:
            raise ValueError("Anomaly threshold not set. Call set_anomaly_threshold() first.")
        
        errors = self.calculate_reconstruction_error(X)
        predictions = (errors > self.anomaly_threshold).astype(int)
        
        if return_scores:
            return predictions, errors
        return predictions
    
    def evaluate(self, X_test, y_test):
        """
        Comprehensive evaluation on test data
        """
        
        print("\n" + "=" * 60)
        print("Autoencoder Evaluation Results")
        print("=" * 60)
        
        predictions, error_scores = self.predict_anomalies(X_test, return_scores=True)
        
        # Metrics
        accuracy = np.mean(predictions == y_test)
        roc_auc = roc_auc_score(y_test, error_scores)
        cm = confusion_matrix(y_test, predictions)
        tn, fp, fn, tp = cm.ravel()
        
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        
        print(f"\n📈 Classification Metrics:")
        print(f"   Accuracy:  {accuracy:.4f}")
        print(f"   Precision: {precision:.4f}")
        print(f"   Recall:    {recall:.4f}")
        print(f"   F1-Score:  {f1:.4f}")
        print(f"   ROC-AUC:   {roc_auc:.4f}")
        
        print(f"\n🎯 Confusion Matrix:")
        print(f"   True Negatives:  {tn}")
        print(f"   False Positives: {fp}")
        print(f"   False Negatives: {fn}")
        print(f"   True Positives:  {tp}")
        
        print(f"\n📋 Detailed Classification Report:")
        print(classification_report(
            y_test, predictions,
            target_names=['Normal', 'Anomaly']
        ))
        
        print("=" * 60)
        
        return {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'roc_auc': roc_auc,
            'confusion_matrix': cm,
            'predictions': predictions,
            'error_scores': error_scores
        }
    
    def plot_training_history(self, history, save_path='./results/autoencoder_training.png'):
        """Plot training loss curves"""
        import os
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        plt.figure(figsize=(12, 4))
        
        plt.subplot(1, 2, 1)
        plt.plot(history.history['loss'], label='Training Loss')
        if 'val_loss' in history.history:
            plt.plot(history.history['val_loss'], label='Validation Loss')
        plt.xlabel('Epoch')
        plt.ylabel('Loss (MSE)')
        plt.title('Autoencoder Training Loss')
        plt.legend()
        plt.grid(alpha=0.3)
        
        # Distribution of reconstruction errors
        plt.subplot(1, 2, 2)
        # This would be plotted after evaluation
        plt.title('Reconstruction Error Distribution')
        plt.xlabel('Reconstruction Error (MSE)')
        plt.ylabel('Frequency')
        
        plt.tight_layout()
        plt.savefig(save_path, dpi=300)
        print(f"📊 Training history saved to {save_path}")
        plt.close()
    
    def plot_anomaly_detection(self, y_test, error_scores, save_path='./results/anomaly_detection.png'):
        """Plot anomaly detection results"""
        import os
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
        
        # Reconstruction error distribution
        ax = axes[0, 0]
        normal_errors = error_scores[y_test == 0]
        anomaly_errors = error_scores[y_test == 1]
        
        ax.hist(normal_errors, bins=50, alpha=0.6, label='Normal', color='blue')
        ax.hist(anomaly_errors, bins=50, alpha=0.6, label='Anomaly', color='red')
        ax.axvline(self.anomaly_threshold, color='green', linestyle='--', 
                  label=f'Threshold: {self.anomaly_threshold:.4f}')
        ax.set_xlabel('Reconstruction Error (MSE)')
        ax.set_ylabel('Frequency')
        ax.set_title('Reconstruction Error Distribution')
        ax.legend()
        ax.set_yscale('log')
        ax.grid(alpha=0.3)
        
        # ROC Curve
        ax = axes[0, 1]
        fpr, tpr, _ = roc_curve(y_test, error_scores)
        auc = roc_auc_score(y_test, error_scores)
        ax.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC (AUC={auc:.4f})')
        ax.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
        ax.set_xlabel('False Positive Rate')
        ax.set_ylabel('True Positive Rate')
        ax.set_title('ROC Curve')
        ax.legend()
        ax.grid(alpha=0.3)
        
        # Confusion Matrix
        ax = axes[1, 0]
        predictions = (error_scores > self.anomaly_threshold).astype(int)
        cm = confusion_matrix(y_test, predictions)
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                   xticklabels=['Normal', 'Anomaly'],
                   yticklabels=['Normal', 'Anomaly'])
        ax.set_ylabel('True Label')
        ax.set_xlabel('Predicted Label')
        ax.set_title('Confusion Matrix')
        
        # Error scores over samples
        ax = axes[1, 1]
        normal_mask = y_test == 0
        ax.scatter(np.where(normal_mask)[0], error_scores[normal_mask], 
                  alpha=0.3, s=10, color='blue', label='Normal')
        ax.scatter(np.where(~normal_mask)[0], error_scores[~normal_mask], 
                  alpha=0.3, s=10, color='red', label='Anomaly')
        ax.axhline(self.anomaly_threshold, color='green', linestyle='--', 
                  label=f'Threshold')
        ax.set_xlabel('Sample Index')
        ax.set_ylabel('Reconstruction Error (MSE)')
        ax.set_title('Reconstruction Error Over Samples')
        ax.legend()
        ax.grid(alpha=0.3)
        
        plt.tight_layout()
        plt.savefig(save_path, dpi=300)
        print(f"📊 Anomaly detection plot saved to {save_path}")
        plt.close()
    
    def save_model(self, filepath='./models/autoencoder_ids.h5'):
        """Save trained autoencoder"""
        import os
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        self.model.save(filepath)
        
        # Save threshold separately
        joblib.dump({
            'threshold': self.anomaly_threshold,
            'input_dim': self.input_dim,
            'encoding_dim': self.encoding_dim,
            'hidden_dims': self.hidden_dims
        }, filepath.replace('.h5', '_config.pkl'))
        
        print(f"💾 Model saved to {filepath}")
    
    def load_model(self, filepath='./models/autoencoder_ids.h5'):
        """Load saved autoencoder"""
        self.model = keras.models.load_model(filepath)
        
        config_file = filepath.replace('.h5', '_config.pkl')
        config = joblib.load(config_file)
        self.anomaly_threshold = config['threshold']
        self.input_dim = config['input_dim']
        self.encoding_dim = config['encoding_dim']
        self.hidden_dims = config['hidden_dims']
        
        self.is_trained = True
        print(f"✅ Model loaded from {filepath}")


def train_autoencoder_pipeline(X_train, X_val, X_test, y_test, input_dim=20):
    """Complete training pipeline for Autoencoder"""
    
    print("\n" + "=" * 70)
    print("AUTOENCODER IDS - COMPLETE PIPELINE")
    print("=" * 70)
    
    # Initialize model
    ae = AnomalyDetectionAutoencoder(input_dim=input_dim)
    
    # Train
    history = ae.train(X_train, X_val, epochs=50, batch_size=32)
    
    # Set threshold on validation set
    ae.set_anomaly_threshold(X_val, percentile=95)
    
    # Evaluate
    metrics = ae.evaluate(X_test, y_test)
    
    # Visualizations
    ae.plot_training_history(history)
    ae.plot_anomaly_detection(y_test, metrics['error_scores'])
    
    # Save
    ae.save_model()
    
    return ae, metrics


if __name__ == "__main__":
    # Example with synthetic data
    from sklearn.datasets import make_classification
    from sklearn.model_selection import train_test_split
    
    X, y = make_classification(
        n_samples=5000,
        n_features=20,
        n_informative=15,
        n_redundant=5,
        weights=[0.85, 0.15],
        random_state=42
    )
    
    # Normalize data
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler()
    X = scaler.fit_transform(X)
    
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.4, random_state=42
    )
    
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42
    )
    
    ae, metrics = train_autoencoder_pipeline(X_train, X_val, X_test, y_test, input_dim=20)
    
    print("\n✅ Autoencoder IDS training complete!")
