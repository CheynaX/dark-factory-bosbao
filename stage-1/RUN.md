# Exposure Stage 1

Build and run:

```sh
docker build -t exposure-stage1 ./stage-1
docker run -p 8000:8000 -e PORT=8000 exposure-stage1
```

Without Docker:

```sh
cd stage-1
PORT=8000 python3 app.py
```
