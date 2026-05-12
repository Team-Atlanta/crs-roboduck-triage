FROM gcr.io/oss-fuzz-base/base-runner

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

# Install Python dependencies for LLM dedup (layer 2)
RUN pip3 install --no-cache-dir litellm

# Copy dedup package and triage runner
COPY ./roboduck_dedup /opt/roboduck_dedup
COPY ./triage_runner.py /usr/local/bin/triage_runner.py

ENTRYPOINT ["python3", "/usr/local/bin/triage_runner.py"]
