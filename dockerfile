FROM python:3.11-slim

WORKDIR /app

# Install standard dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Bundle local source files into execution path
COPY main.py .

EXPOSE 10000

# Execute server initialization instance
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "10000"]
