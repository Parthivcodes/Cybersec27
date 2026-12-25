"""Derived passive features shared by fitting, scoring and tree explanations."""


def enrich(values):
    duration, forward, backward, sent, received, _, _, _ = (values[c] for c in values)
    packets = forward + backward
    return values.assign(
        packets_per_second=packets * 1_000_000 / (duration + 1),
        bytes_per_second=(sent + received) * 1_000_000 / (duration + 1),
        forward_mean=sent / forward.clip(lower=1),
        backward_mean=received / backward.clip(lower=1),
        forward_share=forward / packets,
        sent_share=sent / (sent + received).clip(lower=1),
    )

EXTRA = ["Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Mean", "Bwd IAT Mean",
         "Fwd Pkt Len Min", "Bwd Pkt Len Min", "SYN Flag Cnt", "RST Flag Cnt", "ACK Flag Cnt",
         "PSH Flag Cnt", "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Header Len", "Bwd Header Len"]


def extended_inputs(frame, values):
    import pandas as pd
    extra = frame.loc[values.index, EXTRA].apply(pd.to_numeric, errors="coerce")
    extra = extra.where(extra.abs() < 1e18, -1).fillna(-1)
    return pd.concat([enrich(values), extra], axis=1)
