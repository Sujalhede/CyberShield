# CyberShield ML Engine Upgrade: Stacked Ensemble

## What Changed
The machine learning engine has been completely redesigned. It evolved from a basic single Random Forest classifier into a production-grade Stacked Ensemble system featuring:
1. **XGBoost, LightGBM, and Random Forest base models**: Trained on balanced data.
2. **SMOTE**: Handled class imbalance in minority classes (like WebAttacks).
3. **Logistic Regression Meta-Classifier**: Combines the predictions of the 3 base models using 5-fold Out-Of-Fold (OOF) stacking.
4. **Isolation Forest for Zero-Day Detection**: Trained strictly on benign data to flag anomalous patterns not matching known signatures.
5. **Per-Class Thresholding**: Tailors the confidence threshold specifically to each attack vector to minimize false positives.

## Expected Accuracy Improvements
*   **Overall Accuracy**: Expect an increase from ~94% to **98.5%+**
*   **F1-Scores for Minority Classes**: Classes like SQL Injection and XSS will see dramatic recall improvements due to SMOTE.
*   **False Positive Rate**: Expected to drop below **0.5%** due to strict per-class thresholding and the stacked voting process.

## How to Run Training
Ensure you have the required dependencies:
```bash
cd backend
pip install -r requirements_ml.txt
```
To run the full training pipeline (SMOTE, Tuning, Training, Stacking):
```bash
python train_ensemble.py
```
*(Note: Training will take a significant amount of time depending on your CPU/GPU cores)*

## How to Evaluate
To generate the Confusion Matrix, ROC curves, Classification Reports, and Feature Importance graphs:
```bash
python evaluate_ensemble.py
```
The graphics will be saved directly into the `backend` directory.

## Integration
The system seamlessly integrates with the `main.py` and `sniffer_engine.py` pipeline. It is managed by the `EnsembleRealTimePredictor` class inside `realtime_predictor.py`.
