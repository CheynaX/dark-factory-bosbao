# Exposure Stage 4

Build and run:

```sh
docker build -t exposure-stage4 ./stage-4
docker run -p 8000:8000 -e PORT=8000 exposure-stage4
```

Without Docker:

```sh
cd stage-4
PORT=8000 python3 app.py
```
