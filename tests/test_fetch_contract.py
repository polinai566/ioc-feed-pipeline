import fetch


def test_non_dict_body_maps_to_exit_2(cli, stub_post):
    cli()
    stub_post([])
    assert fetch.main() == 2
