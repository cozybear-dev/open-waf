# sqlmap, nuclei and ZAP in one place, all of a fixed version.
FROM projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei
FROM zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
USER root
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY sqlmap-1.10.12-py2.py3-none-any.whl /tmp/
RUN pip install --no-index --no-deps --break-system-packages /tmp/sqlmap-1.10.12-py2.py3-none-any.whl
ADD nuclei-templates-10.5.4.tar.gz /templates
COPY attack.py /attack.py
RUN chmod -R a+rX /templates
USER zap
ENTRYPOINT ["python3", "/attack.py"]
