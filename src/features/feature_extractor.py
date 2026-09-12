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

        return {
            "duration": duration,
            "spkts": spkts,
            "dpkts": dpkts,
            "sbytes": sbytes,
            "dbytes": dbytes,
            "rate": rate,
            "smean": smean,
            "dmean": dmean
        }