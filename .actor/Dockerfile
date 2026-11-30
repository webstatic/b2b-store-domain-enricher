FROM apify/actor-python:3.13

COPY --chown=myuser:myuser requirements.txt ./

RUN echo "Python version:" \
    && python --version \
    && pip install --no-cache-dir -r requirements.txt \
    && echo "Installed packages:" \
    && pip freeze

COPY --chown=myuser:myuser . ./

CMD ["python3", "-m", "src"]
