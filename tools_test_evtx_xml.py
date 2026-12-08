from pathlib import Path
from time import perf_counter
from Evtx.Evtx import Evtx

source = Path("evidence/Security.evtx")
limit = 27765
tested = 0
errors = 0
start = perf_counter()

with Evtx(str(source)) as log:
    for record in log.records():
        try:
            xml = record.xml()
            if not xml:
                errors += 1
        except Exception as exc:
            errors += 1
            print(
                f"XML error near sample record {tested + 1}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )

        tested += 1

        if tested % 100 == 0:
            print(f"Rendered {tested} records; errors={errors}", flush=True)

        if tested >= limit:
            break

print(f"\nSample records rendered: {tested}")
print(f"XML errors: {errors}")
print(f"Elapsed seconds: {perf_counter() - start:.2f}")