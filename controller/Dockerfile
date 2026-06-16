FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY feature_extractor.py .
COPY controller.py .
# Copy pre-trained model (you will need to add model.pkl)
COPY model.pkl .

USER 1000:1000

CMD ["python", "controller.py"]