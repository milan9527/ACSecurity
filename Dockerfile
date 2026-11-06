FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/python:3.12-slim AS dependencies
ARG TARGETARCH
COPY requirements.txt /requirements.txt
RUN case "$TARGETARCH" in amd64) wheel_arch=x86_64 ;; arm64) wheel_arch=aarch64 ;; *) exit 1 ;; esac && \
    pip install --no-cache-dir --only-binary=:all: --python-version=3.12 \
    --platform manylinux_2_34_$wheel_arch --platform manylinux_2_28_$wheel_arch \
    --platform manylinux2014_$wheel_arch --target /opt/python -r /requirements.txt
FROM public.ecr.aws/docker/library/python:3.12-slim
WORKDIR /app
COPY --from=dependencies /opt/python /opt/python
COPY app ./app
USER 10001
ENV PYTHONUNBUFFERED=1 AWS_DEFAULT_REGION=us-east-1 PYTHONPATH=/opt/python
EXPOSE 8000 8080 8081
CMD ["python","-m","app.server"]
