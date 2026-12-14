# Exposure Stage 2

Build and run:

```sh
docker build -t exposure-stage2 ./stage-2
docker run -p 8000:8000 -e PORT=8000 exposure-stage2
```

Without Docker:

```sh
cd stage-2
PORT=8000 python3 app.py
```
