const mockData = {

    attack: {
        active: true,
        confidence: 0.98
    },

    blocked_sources: [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3"
    ],

    detection_enabled: true,

    features: {
        "10.0.0.100": {
            packet_rate: 1500,
            byte_rate: 250000,
            syn_rate: 1200
        }
    },

    links: [
        {
            src: "S1",
            dst: "S2",
            utilization: 65
        },
        {
            src: "S2",
            dst: "S3",
            utilization: 42
        },
        {
            src: "S3",
            dst: "S4",
            utilization: 78
        }
    ],

    traffic: {
        labels: ["10:00", "10:01", "10:02", "10:03",
            "10:04", "10:05", "10:06"],

        values: [20, 25, 22, 35, 90, 120, 150]
    }
};