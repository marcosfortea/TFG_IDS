class FeatureExtractor:

    @staticmethod
    def extract(flow):

        duration = flow.duration()

        spkts = flow.spkts
        dpkts = flow.dpkts

        sbytes = flow.sbytes
        dbytes = flow.dbytes

        # Tasa de paquetes por segundo
        rate = 0

        if duration > 0:
            rate = (spkts + dpkts) / duration

        # Tamaño medio de los paquetes enviados
        smean = 0

        if spkts > 0:
            smean = sbytes / spkts

        # Tamaño medio de los paquetes recibidos
        dmean = 0

        if dpkts > 0:
            dmean = dbytes / dpkts

        # Carga en bits por segundo. 0 si dur=0, nunca inf/NaN (dur=0 solo
        # puede pasar con un único paquete, no hay "por segundo" que calcular).
        sload = 0
        dload = 0

        if duration > 0:
            sload = sbytes * 8 / duration
            dload = dbytes * 8 / duration

        return {
            "duration": duration,
            "proto": flow.protocol.lower(),
            "spkts": spkts,
            "dpkts": dpkts,
            "sbytes": sbytes,
            "dbytes": dbytes,
            "rate": rate,
            # 0 si esa dirección no ha visto ningún paquete (flujo unidireccional)
            "sttl": flow.sttl if flow.sttl is not None else 0,
            "dttl": flow.dttl if flow.dttl is not None else 0,
            "sload": sload,
            "dload": dload,
            "smean": smean,
            "dmean": dmean
        }
