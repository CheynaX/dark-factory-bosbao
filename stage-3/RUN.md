# Exposure Stage 3

Build and run:

```sh
docker build -t exposure-stage3 ./stage-3
docker run -p 8000:8000 -e PORT=8000 exposure-stage3
```

Without Docker:

```sh
cd stage-3
PORT=8000 python3 app.py
```
