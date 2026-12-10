        assert_eq!(normalize_poll_interval(1), 30);
        assert_eq!(normalize_poll_interval(45), 45);
        assert_eq!(normalize_poll_interval(90), 60);