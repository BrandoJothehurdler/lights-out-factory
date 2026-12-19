# Run

Build and start (no manual setup; the service reads `PORT` from the environment):

```sh
docker build -t exposure-stage1 .
docker run -e PORT=8000 -p 8000:8000 exposure-stage1
```

Then `GET http://localhost:8000/health` returns 200 once ready.
State is kept on disk inside the container (`/app/data`), so it survives a
container restart. The service makes no outbound network calls at run time.
