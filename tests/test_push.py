import json

import boto3
import pytest
from moto import mock_aws

from terrafound.cli import main

STATE = {"version": 4, "serial": 1, "lineage": "x", "resources": []}


@pytest.fixture
def aws_env(monkeypatch):
    for k in ("AWS_ENDPOINT_URL", "AWS_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    with mock_aws():
        yield


@pytest.mark.parametrize("region", ["eu-west-2", "us-east-1"])
def test_backend_block_uses_the_buckets_region(aws_env, tmp_path, capsys, region):
    s3 = boto3.client("s3", region_name=region)
    kw = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket="tf-state", **kw)
    p = tmp_path / "s.tfstate"
    p.write_text(json.dumps(STATE))
    assert main(["push", str(p), "s3://tf-state/app/terraform.tfstate"]) == 0
    assert f'region       = "{region}"' in capsys.readouterr().out
    assert boto3.client("s3", region_name=region).get_object(Bucket="tf-state", Key="app/terraform.tfstate")
