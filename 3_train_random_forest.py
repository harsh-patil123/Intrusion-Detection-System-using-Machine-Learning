"""
Random Forest Model Training for IDS
Supervised learning approach for network intrusion classification
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    roc_curve, precision_recall_curve, f1_score
)
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
from tqdm import tqdm

class RandomForestIDS:
    """
    Random Forest based Intrusion Detection System
    Fast, interpretable supervised learning model
    """
    
    def __init__(self, n_estimators=100, max_depth=20, n_jobs=-1, random_state=42):
        """
        Args:
            n_estimators: Number of trees in forest
            max_depth: Maximum depth of trees
            n_jobs: Parallel jobs (-1 = all cores)
            random_state: Seed for reproducibility
        """
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            n_jobs=n_jobs,
            random_state=random_state,
            class_weight='balanced',  # Handle class imbalance
            verbose=1
        )
        
        self.feature_importances_ = None
        self.is_trained = False
    
    def train(self, X_train, y_train, validation_data=None):
        """
        Train Random Forest model
        
        Args:
            X_train: Training features
            y_train: Training labels
            validation_data: Optional (X_val, y_val) tuple
        """
        
        print("\n" + "=" * 60)
        print("Training Random Forest Model")
        print("=" * 60)
        
        print(f"📊 Dataset Info:")
        print(f"   Training samples: {X_train.shape[0]}")
        print(f"   Features: {X_train.shape[1]}")
        print(f"   Class distribution:")
        print(f"      Benign: {(y_train == 0).sum()} ({(y_train == 0).sum()/len(y_train)*100:.2f}%)")
        print(f"      Attack: {(y_train == 1).sum()} ({(y_train == 1).sum()/len(y_train)*100:.2f}%)")
        
        print("\n🤖 Training Random Forest...")
        self.model.fit(X_train, y_train)
        
        self.feature_importances_ = self.model.feature_importances_
        self.is_trained = True
        
        # Training accuracy
        train_acc = self.model.score(X_train, y_train)
        print(f"✅ Training Accuracy: {train_acc:.4f}")
        
        # Validation accuracy if provided
        if validation_data is not None:
            X_val, y_val = validation_data
            val_acc = self.model.score(X_val, y_val)
            print(f"✅ Validation Accuracy: {val_acc:.4f}")
        
        print("=" * 60)
    
    def evaluate(self, X_test, y_test, feature_names=None):
        """
        Comprehensive model evaluation
        
        Args:
            X_test: Test features
            y_test: Test labels
            feature_names: Column names for feature importance analysis
        
        Returns:
            Dictionary with evaluation metrics
        """
        
        if not self.is_trained:
            raise ValueError("Model must be trained before evaluation")
        
        print("\n" + "=" * 60)
        print("Model Evaluation Results")
        print("=" * 60)
        
        # Predictions
        y_pred = self.model.predict(X_test)
        y_pred_proba = self.model.predict_proba(X_test)[:, 1]
        
        # Metrics
        accuracy = self.model.score(X_test, y_test)
        precision = self._calculate_precision(y_test, y_pred)
        recall = self._calculate_recall(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        roc_auc = roc_auc_score(y_test, y_pred_proba)
        
        print(f"\n📈 Classification Metrics:")
        print(f"   Accuracy:  {accuracy:.4f}")
        print(f"   Precision: {precision:.4f}")
        print(f"   Recall:    {recall:.4f}")
        print(f"   F1-Score:  {f1:.4f}")
        print(f"   ROC-AUC:   {roc_auc:.4f}")
        
        # Confusion Matrix
        cm = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel()
        
        print(f"\n🎯 Confusion Matrix:")
        print(f"   True Negatives:  {tn}")
        print(f"   False Positives: {fp}")
        print(f"   False Negatives: {fn}")
        print(f"   True Positives:  {tp}")
        
        # Detailed classification report
        print(f"\n📋 Detailed Classification Report:")
        print(classification_report(
            y_test, y_pred,
            target_names=['Benign', 'Attack']
        ))
        
        # Feature importance
        if feature_names is not None:
            print(f"\n🔍 Top 10 Most Important Features:")
            importance_df = pd.DataFrame({
                'feature': feature_names,
                'importance': self.feature_importances_
            }).sort_values('importance', ascending=False)
            
            for idx, row in importance_df.head(10).iterrows():
                print(f"   {row['feature']}: {row['importance']:.4f}")
        
        print("=" * 60)
        
        # Return metrics for comparison
        return {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'roc_auc': roc_auc,
            'confusion_matrix': cm,
            'y_pred': y_pred,
            'y_pred_proba': y_pred_proba
        }
    
    def _calculate_precision(self, y_true, y_pred):
        """Calculate precision"""
        tp = np.sum((y_pred == 1) & (y_true == 1))
        fp = np.sum((y_pred == 1) & (y_true == 0))
        return tp / (tp + fp) if (tp + fp) > 0 else 0
    
    def _calculate_recall(self, y_true, y_pred):
        """Calculate recall"""
        tp = np.sum((y_pred == 1) & (y_true == 1))
        fn = np.sum((y_pred == 0) & (y_true == 1))
        return tp / (tp + fn) if (tp + fn) > 0 else 0
    
    def predict_single(self, sample_features):
        """
        Predict for a single sample
        
        Args:
            sample_features: 1D array or DataFrame row with features
        
        Returns:
            Prediction (0=Benign, 1=Attack) and probability
        """
        
        if not self.is_trained:
            raise ValueError("Model must be trained before prediction")
        
        sample = np.array(sample_features).reshape(1, -1)
        prediction = self.model.predict(sample)[0]
        probability = self.model.predict_proba(sample)[0][1]
        
        return prediction, probability
    
    def predict_batch(self, X):
        """
        Batch prediction with probabilities
        """
        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)[:, 1]
        
        return predictions, probabilities
    
    def save_model(self, filepath='./models/random_forest_ids.pkl'):
        """Save trained model"""
        import os
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump(self.model, filepath)
        print(f"💾 Model saved to {filepath}")
    
    def load_model(self, filepath='./models/random_forest_ids.pkl'):
        """Load pre-trained model"""
        self.model = joblib.load(filepath)
        self.is_trained = True
        self.feature_importances_ = self.model.feature_importances_
        print(f"✅ Model loaded from {filepath}")
    
    def plot_confusion_matrix(self, y_test, y_pred, save_path='./results/cm_random_forest.png'):
        """Plot and save confusion matrix"""
        import os
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        cm = confusion_matrix(y_test, y_pred)
        
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', cbar=False,
                    xticklabels=['Benign', 'Attack'],
                    yticklabels=['Benign', 'Attack'])
        plt.title('Confusion Matrix - Random Forest IDS')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.tight_layout()
        plt.savefig(save_path, dpi=300)
        print(f"📊 Confusion matrix saved to {save_path}")
        plt.close()
    
    def plot_roc_curve(self, y_test, y_pred_proba, save_path='./results/roc_random_forest.png'):
        """Plot and save ROC curve"""
        import os
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        fpr, tpr, _ = roc_curve(y_test, y_pred_proba)
        auc = roc_auc_score(y_test, y_pred_proba)
        
        plt.figure(figsize=(8, 6))
        plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (AUC = {auc:.4f})')
        plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--', label='Random')
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('ROC Curve - Random Forest IDS')
        plt.legend(loc="lower right")
        plt.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig(save_path, dpi=300)
        print(f"📊 ROC curve saved to {save_path}")
        plt.close()
    
    def plot_feature_importance(self, feature_names, top_k=15, 
                               save_path='./results/feature_importance.png'):
        """Plot and save feature importance"""
        import os
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        importance_df = pd.DataFrame({
            'feature': feature_names,
            'importance': self.feature_importances_
        }).sort_values('importance', ascending=False).head(top_k)
        
        plt.figure(figsize=(10, 8))
        plt.barh(range(len(importance_df)), importance_df['importance'])
        plt.yticks(range(len(importance_df)), importance_df['feature'])
        plt.xlabel('Importance')
        plt.title(f'Top {top_k} Feature Importance - Random Forest IDS')
        plt.gca().invert_yaxis()
        plt.tight_layout()
        plt.savefig(save_path, dpi=300)
        print(f"📊 Feature importance plot saved to {save_path}")
        plt.close()


def train_random_forest_pipeline(X_train, X_test, y_train, y_test, feature_names=None):
    """
    Complete training and evaluation pipeline for Random Forest
    """
    
    print("\n" + "=" * 70)
    print("RANDOM FOREST IDS - COMPLETE PIPELINE")
    print("=" * 70)
    
    # Initialize model
    rf_ids = RandomForestIDS(n_estimators=100, max_depth=20)
    
    # Train
    rf_ids.train(X_train, y_train, validation_data=(X_test, y_test))
    
    # Evaluate
    metrics = rf_ids.evaluate(X_test, y_test, feature_names=feature_names)
    
    # Generate visualizations
    rf_ids.plot_confusion_matrix(y_test, metrics['y_pred'])
    rf_ids.plot_roc_curve(y_test, metrics['y_pred_proba'])
    
    if feature_names:
        rf_ids.plot_feature_importance(feature_names)
    
    # Save model
    rf_ids.save_model()
    
    return rf_ids, metrics


if __name__ == "__main__":
    # Example with synthetic data
    from sklearn.datasets import make_classification
    
    X, y = make_classification(
        n_samples=5000,
        n_features=20,
        n_informative=15,
        n_redundant=5,
        weights=[0.8, 0.2],
        random_state=42
    )
    
    from sklearn.model_selection import train_test_split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )
    
    feature_names = [f'Feature_{i}' for i in range(X.shape[1])]
    
    rf_ids, metrics = train_random_forest_pipeline(
        X_train, X_test, y_train, y_test, feature_names
    )
    
    print("\n✅ Random Forest IDS training complete!")
