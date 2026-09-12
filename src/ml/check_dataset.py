import pandas as pd


training_file = "data/UNSW_NB15_training-set.csv"
testing_file = "data/UNSW_NB15_testing-set.csv"


training_data = pd.read_csv(training_file)
testing_data = pd.read_csv(testing_file)


print("===== TRAINING SET =====")
print("Filas:", len(training_data))
print("Columnas:", len(training_data.columns))

print("\n===== TESTING SET =====")
print("Filas:", len(testing_data))
print("Columnas:", len(testing_data.columns))

print("\n===== COLUMNAS =====")
print(training_data.columns.tolist())

print("\n===== PRIMERAS FILAS =====")
print(training_data.head())